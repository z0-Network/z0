//! z0 ledger state machine.
//!
//! Owns the authenticated-state half of a private payment that the proof cannot supply
//! (docs/private-transition-state.md): the note commitment tree, the origin tree, the spent
//! nullifier set, anchor history, finality and branch changes. Every proof is checked against a
//! context the ledger derives itself; nothing about anchors, origin snapshots, heights or spent
//! status is taken from a submitter.
//!
//! Rules implemented here:
//! * A block at height h extends a known parent at h - 1. Its payments are validated in order
//!   against the parent state: canonical statement, chain/protocol/tag, every nullifier absent
//!   from the branch and unique within the block, reference height in the payment window, anchor
//!   eligible, and the proof verified against the ledger-derived `TransportContext`.
//! * Reference height: every payment names the height r it was proven against. The ledger
//!   requires r <= parent and parent - r <= payment_window, and builds the context with
//!   `parent_height = r` and the origin snapshot recorded at r on the active branch. This is
//!   sound for later inclusion because the relation's only uses of the height are monotone
//!   (reward maturity at r+1, ordinary origin height <= r) and the origin tree is append-only,
//!   so a record in the snapshot at r stays in the history. Nullifiers are checked against the
//!   spent set at the actual parent.
//! * Anchor eligibility: the anchor equals the note-tree root after some block h' on the active
//!   branch with h' <= the branch's final height at the parent, h' <= r and
//!   parent - h' <= anchor_window. The branch's final height is
//!   `max(parent - finality_depth, checkpoint-final height of the branch)`
//!   (`branch_final_height`), a function of the block's own ancestry. The node's local
//!   `finalized_height` is never used: it depends on the branches a node has seen, and using it
//!   would let one block be valid on some nodes and invalid on others. This enforces the rule
//!   that newly created outputs cannot be spent onward before finality.
//! * Invalid blocks: only a refusal that is a fault of the block itself
//!   (`LedgerError::is_block_fault`) marks its id invalid for good. Refusals that depend on the
//!   node (finalized height, unknown parent, internal errors) are not remembered.
//! * Every accepted output (reward outputs first, then payment outputs in block order) is
//!   appended to the note tree and gets an origin record (chain, commitment, note version 2,
//!   statement protocol version, validation tag, block height, kind) in the origin tree, so the
//!   proof's origin and maturity checks run against ledger-created history.
//! * Duplicate commitments: a block is refused if any leaf it creates (reward output, payment
//!   output, bond leaf, exit output, claim note) is already in the note tree on the active branch
//!   or appears twice in the block (`LedgerError::DuplicateCommitment`). Two equal leaves would
//!   open to one note that can be spent only once (a burning attack). Disconnecting a block
//!   releases its leaves, so a competing branch may create the same commitment.
//! * Reward outputs are refused unless a `RewardPolicy` accepts them. `NoIssuance` refuses all
//!   of them; `issuance::SplitIssuance` is the 60/30/10 rule. The policy is given the cumulative
//!   issuance before the block and reports what the block issues; the ledger keeps the
//!   cumulative total per block (reverted with the block on reorg, part of `state_digest`) and
//!   refuses any block that would take it above `z0_core::ISSUANCE_CAP`.
//! * Branch changes disconnect to the fork point and connect the new branch, re-validating every
//!   block. A failure restores the previous branch exactly. Nothing at or below the finalized
//!   height can be disconnected.
//! * Finality is only advanced by an explicit `finalize(height)` call. It bounds reorganization
//!   on this node and is not a validity rule. With staking-checkpoint finality configured
//!   (`set_finality`, see `finality`), the ledger tracks justified and final checkpoints per
//!   branch from the vote batches in blocks, and the node finalizes `checkpoint_final_height`
//!   and nothing else. Depth never finalizes: `prune_reorg_data` and `prune_side_blocks` bound
//!   memory without claiming finality.
//!
//! Not claimed here: power-loss durability beyond fsync, and the zero-knowledge and PQ128
//! properties of the proof verifier plugged in (those belong to the verifier).

pub mod accounts;
pub mod aggregate;
pub mod archive;
mod archived;
mod checkpoint;
pub mod commitment;
pub mod epoch;
pub mod finality;
pub mod governance;
pub mod history;
mod journal;
pub mod issuance;
pub mod paths;
pub mod freereg;
pub mod registry;
pub mod snap;
pub mod stake;

/// The accounting crate the ledger is built on (amounts and epoch supply types in its API).
pub use z0_core;

pub use archived::ArchiveCounts;
pub use commitment::ChainState;
pub use history::HistoryProof;
pub use registry::{BurnKind, BurnRecord, RegistryEntry, RegistryParams, RegistryReject};
pub use journal::{decode_block_body, decode_body, encode_block_body, encode_body, encode_reward_parts, encode_transaction_parts, DurableLedger, JournalError, RecoveryReport};
pub use stake::{
    decode_stake_context, BondRecord, EvidenceStatement, NoStakeVerifier, SlashRecord, StakeContext, StakeKind, UnbondRecord, StakeParams, StakeProofVerifier, StakeReject,
    StakeSuite, StakeSummary, StakeTx, Tally, VoteRecord, DEFAULT_STAKE_PROOF_SUITE,
};
#[cfg(feature = "dev-stake-native")]
pub use stake::{NativeStakeVerifier, NativeStakeVerifierFor};

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;

use sha3::{Digest, Sha3_512};
use z0_core::{Amount, BlockBudget, EmissionParams, EpochSupplyState};
use z0_relation::{
    ChainId, CommitmentFrontier, Digest64, TransportContext, OriginFrontier, OriginKindClaim, OriginRecord,
    PaymentStatement, MAX_FRONTIER_BATCH, MAX_STATEMENT_BYTES, RECIPIENT_NOTE_VERSION,
};

pub type BlockId = Digest64;

/// Parent value of the genesis block.
pub const NO_PARENT: BlockId = [0; 64];
/// Provisional limits, not production consensus parameters.
pub const MAX_BLOCK_PAYMENTS: usize = 256;
/// The miner notes (`issuance::MAX_MINER_OUTPUTS`), development, two founders and one spare.
pub const MAX_BLOCK_REWARD_OUTPUTS: usize = issuance::MAX_MINER_OUTPUTS + 4;
/// Most reward output commitments in a block: the reward notes and one per claim.
pub const MAX_BLOCK_REWARD_COMMITMENTS: usize = MAX_BLOCK_REWARD_OUTPUTS + accounts::MAX_BLOCK_CLAIMS;
/// Most reward openings in a block: the reward notes, the credits and the claims.
pub const MAX_BLOCK_REWARD_OPENINGS: usize = MAX_BLOCK_REWARD_COMMITMENTS + accounts::MAX_BLOCK_CREDITS;
/// Absolute ceiling on any proof a network may allow (the record bound of the journal and the
/// store). It is never a default: a network that wants proofs this large lists them per suite
/// in its [`BlockLimits`] (the legacy dev network, [`BlockLimits::legacy_dev`]).
pub const MAX_PROOF_BYTES: usize = 1 << 30;

/// Proof limit of a suite the network's [`BlockLimits`] does not list (and of every suite under
/// `BlockLimits::default()`), at most the block byte limit. Larger proofs need an explicit limit
/// from the profile.
pub const DEFAULT_PROOF_LIMIT: usize = 32 << 20;

/// Consensus size limits of a network: a block byte limit and a proof
/// byte limit per proof suite, on top of the fixed caps. Default: no block byte limit and
/// [`DEFAULT_PROOF_LIMIT`] per proof.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockLimits {
    /// Largest block body in bytes, as [`encode_block_body`] encodes it (rewards, payments and
    /// the stake section). `None` = no byte limit.
    pub max_block_bytes: Option<usize>,
    /// Largest payment proof in bytes, per payment suite (at most [`MAX_PROOF_BYTES`]).
    /// Unlisted suites: [`DEFAULT_PROOF_LIMIT`], at most `max_block_bytes`.
    pub payment_proof_bytes: Vec<(u16, usize)>,
    /// Largest stake proof in bytes, per stake suite (at most
    /// [`stake::MAX_STAKE_PROOF_BYTES`]). Unlisted suites: [`DEFAULT_PROOF_LIMIT`], at most
    /// `max_block_bytes`.
    pub stake_proof_bytes: Vec<(u16, usize)>,
}

impl BlockLimits {
    /// The legacy dev network (no profile): suite 1 payment and stake proofs up to the absolute
    /// ceiling, as that network always allowed. Stated here so that no other network inherits it.
    pub fn legacy_dev() -> Self {
        Self {
            max_block_bytes: None,
            payment_proof_bytes: vec![(DEFAULT_PROOF_SUITE, MAX_PROOF_BYTES)],
            stake_proof_bytes: vec![(stake::DEFAULT_STAKE_PROOF_SUITE, stake::MAX_STAKE_PROOF_BYTES)],
        }
    }

    /// Largest payment proof of `suite`.
    pub fn payment_proof_limit(&self, suite: u16) -> usize {
        let cap = self.unlisted_cap();
        self.payment_proof_bytes.iter().find(|(s, _)| *s == suite).map_or(cap, |(_, n)| (*n).min(MAX_PROOF_BYTES))
    }

    /// Largest stake proof of `suite`.
    pub fn stake_proof_limit(&self, suite: u16) -> usize {
        let cap = self.unlisted_cap();
        self.stake_proof_bytes
            .iter()
            .find(|(s, _)| *s == suite)
            .map_or(cap, |(_, n)| (*n).min(stake::MAX_STAKE_PROOF_BYTES))
    }

    fn unlisted_cap(&self) -> usize {
        self.max_block_bytes.map_or(DEFAULT_PROOF_LIMIT, |m| m.min(DEFAULT_PROOF_LIMIT))
    }

    /// Whether a block body of `bytes` encoded bytes is within the limit.
    pub fn block_fits(&self, bytes: usize) -> bool {
        self.max_block_bytes.is_none_or(|m| bytes <= m)
    }
}
/// Upper bound of `RegistryParams::max_per_block`.
pub const MAX_BLOCK_REGISTRATIONS: usize = 32;

/// The smallest public fee of a payment, by its shape (`Ledger::set_fee_floor`). The floor is
/// burned: it leaves the supply and does not reach the miner, so block space costs the block
/// producer as much as anyone. It does not depend on bytes, blocks or time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeFloor {
    /// Atoms per payment.
    pub base: u64,
    /// Atoms per input and per output.
    pub per_item: u64,
}

impl FeeFloor {
    /// The floor of a payment with `inputs` inputs and `outputs` outputs. `None`: overflow.
    pub fn of(&self, inputs: usize, outputs: usize) -> Option<u64> {
        let items = u64::try_from(inputs.checked_add(outputs)?).ok()?;
        self.per_item.checked_mul(items)?.checked_add(self.base)
    }

    fn encode(&self) -> Vec<u8> {
        [&b"z0.ledger.fee-floor.v1"[..], &self.base.to_be_bytes(), &self.per_item.to_be_bytes()].concat()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainParams {
    pub chain_id: ChainId,
    pub protocol_version: u32,
    pub validation_tag: [u8; 32],
    /// Maximum age (in blocks, relative to the parent) of an eligible anchor. Provisional.
    pub anchor_window: u64,
    /// Maximum age (in blocks, relative to the parent) of a payment's reference height. 0 means
    /// a payment must be proven against the exact parent. Provisional.
    pub payment_window: u64,
}

/// One private payment as carried in a block: canonical public statement, proof bytes and the
/// reference height the proof's context was taken at (bound into the block id).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentTx {
    pub statement: Vec<u8>,
    pub proof: Vec<u8>,
    pub reference_height: u64,
    /// Proof system the proof is for (AG-1). [`DEFAULT_PROOF_SUITE`] (the OpenVM suite,
    /// the only one before suites existed) is not encoded anywhere, so blocks, journals and
    /// payment ids made before this field existed keep their exact bytes and ids; any other suite
    /// adds a trailing suite section (see `block_id_full`).
    pub proof_suite: u16,
}

/// Suite 1: the OpenVM payment verifier (network.json `payments` pins).
pub const DEFAULT_PROOF_SUITE: u16 = 1;

impl PaymentTx {
    /// A payment for the default suite.
    pub fn new(statement: Vec<u8>, proof: Vec<u8>, reference_height: u64) -> Self {
        Self { statement, proof, reference_height, proof_suite: DEFAULT_PROOF_SUITE }
    }
}

/// `(index, suite)` of every payment of `payments` whose suite is not the default, in order.
pub fn non_default_suites(payments: &[PaymentTx]) -> Vec<(u32, u16)> {
    payments
        .iter()
        .enumerate()
        .filter(|(_, t)| t.proof_suite != DEFAULT_PROOF_SUITE)
        .map(|(i, t)| (i as u32, t.proof_suite))
        .collect()
}

/// One registered payment proof suite: the verifier for `(protocol_version, suite)` and the
/// block heights it is valid at (`activation_height <= h`, and `h < sunset_height` if set).
pub struct PaymentSuite {
    pub suite: u16,
    pub protocol_version: u32,
    pub activation_height: u64,
    pub sunset_height: Option<u64>,
    pub verifier: Box<dyn PaymentProofVerifier>,
}

impl PaymentSuite {
    pub fn active_at(&self, height: u64) -> bool {
        self.activation_height <= height && self.sunset_height.is_none_or(|s| height < s)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockBody {
    /// Opaque commitment from the consensus layer (work header, checkpoint data). Not
    /// interpreted here; it only makes the block identity depend on it.
    pub header_commitment: [u8; 64],
    /// New reward note commitments. Refused unless the `RewardPolicy` accepts them.
    pub reward_outputs: Vec<Digest64>,
    pub payments: Vec<PaymentTx>,
    /// Public openings of the reward notes, same order as `reward_outputs`
    /// (`issuance::RewardOpening` bytes). Interpreted only by the `RewardPolicy`.
    pub reward_openings: Vec<Vec<u8>>,
    /// The root proof of the block's aggregated payments (`aggregate`); `None` without them.
    pub aggregate: Option<aggregate::AggregateSection>,
}

/// Verifies one payment proof against the context derived by the ledger. Implementations must
/// pin their own program/key material; the ledger never supplies or accepts a verdict.
/// Where the ledger reads back a block body it dropped from memory ([`Ledger::set_body_source`]).
pub trait BodySource: Send + Sync {
    /// The body and stake section of block `id` as accepted, with their digest; `None` if
    /// unavailable. A source may leave out proofs only while the verifiers accept any proof.
    fn load(&self, id: &BlockId) -> Option<(BlockBody, Vec<StakeTx>, BodyDigest)>;
}

pub trait PaymentProofVerifier: Send + Sync {
    fn verify(&self, statement: &[u8], proof: &[u8], context: &TransportContext) -> Result<(), String>;

    /// As `verify`, with `digests` = (SHA3-512 of `statement`, SHA3-512 of `proof`), which the
    /// ledger computed from exactly these bytes. A verifier that keys a cache by them uses these
    /// instead of hashing the proof again.
    fn verify_hashed(&self, statement: &[u8], proof: &[u8], digests: (&Digest64, &Digest64), context: &TransportContext) -> Result<(), String> {
        let _ = digests;
        self.verify(statement, proof, context)
    }

    /// The public values a proof of `statement` carries against `context`, flattened in key
    /// order as canonical field values: the leaf input of a proof that verifies payment proofs.
    fn public_values(&self, statement: &[u8], context: &TransportContext) -> Result<Vec<u32>, String> {
        let _ = (statement, context);
        Err("this payment verifier has no public values".into())
    }
}

/// Decides whether a block may create reward notes. `issuance::SplitIssuance` is the 60/30/10 rule.
pub trait RewardPolicy: Send + Sync {
    /// As `check`, given the block's budget under the epoch staking model
    /// (`EpochSupplyState::block_budget`: the subsidy clipped to the capacity left after the
    /// open staking budgets are reserved). The ledger calls this one. The default ignores the
    /// budget and calls `check` (test policies).
    fn check_budget(
        &self,
        height: u64,
        issued_before: u64,
        _budget: &BlockBudget,
        header_commitment: &[u8; 64],
        reward_outputs: &[Digest64],
        reward_openings: &[Vec<u8>],
    ) -> Result<u64, String> {
        self.check(height, issued_before, header_commitment, reward_outputs, reward_openings)
    }

    /// Fees rule: fees go to the miner. Called after every payment
    /// and stake transaction of the block is staged, with their total `fees` (atoms). Fees are
    /// not issuance: they move existing value to the miner. The default accepts anything (test
    /// policies); `issuance::SplitIssuance` requires the miner note to be exactly
    /// `budget.miner() + fees`.
    fn check_fees(&self, _budget: &BlockBudget, _fees: u64, _reward_openings: &[Vec<u8>]) -> Result<(), String> {
        Ok(())
    }

    /// The capability the chain's rules fix for a reward role: the development capability
    /// (`slot` 0), founder 1 or 2 (`slot` 1 or 2), the launch reserve (`slot` 0). A block of a
    /// note version 3 chain does not carry these capabilities (`issuance::CompactRewardOpening`);
    /// the ledger takes them from here. `None`: this policy fixes no capability for it.
    fn fixed_capability(&self, _role: issuance::RewardRole, _slot: u8) -> Option<Vec<u8>> {
        None
    }

    /// Whether a block may pay several miner notes under this policy. The ledger then takes
    /// them only on a chain with note version 3, each named by its registered handle.
    fn splits_miner_reward(&self) -> bool {
        false
    }

    /// As `check_budget` for a block that also pays `credits` (handle, atoms) to reward
    /// accounts (`accounts`). The credits are part of the miner amount.
    #[allow(clippy::too_many_arguments)]
    fn check_budget_with_credits(
        &self,
        height: u64,
        issued_before: u64,
        budget: &z0_core::BlockBudget,
        header_commitment: &[u8; 64],
        outputs: &[Digest64],
        openings: &[Vec<u8>],
        credits: &[(z0_relation::RegistryHandle, u64)],
    ) -> Result<u64, String> {
        if !credits.is_empty() {
            return Err("this reward policy pays no credits".into());
        }
        self.check_budget(height, issued_before, budget, header_commitment, outputs, openings)
    }

    /// As `check_fees` when `credits` atoms of the miner amount are credits.
    fn check_fees_with_credits(&self, budget: &z0_core::BlockBudget, fees: u64, openings: &[Vec<u8>], credits: u64) -> Result<(), String> {
        if credits != 0 {
            return Err("this reward policy pays no credits".into());
        }
        self.check_fees(budget, fees, openings)
    }

    /// `issued_before` is the cumulative native issuance (atoms) on this branch up to and
    /// including the parent block. On success, returns the atoms this block issues; the ledger
    /// adds it to the cumulative counter and refuses any total above `z0_core::ISSUANCE_CAP`.
    fn check(
        &self,
        height: u64,
        issued_before: u64,
        header_commitment: &[u8; 64],
        reward_outputs: &[Digest64],
        reward_openings: &[Vec<u8>],
    ) -> Result<u64, String>;
}

/// Refuses every reward output. The only policy shipped for non-test use.
pub struct NoIssuance;

impl RewardPolicy for NoIssuance {
    fn check(&self, _: u64, _: u64, _: &[u8; 64], reward_outputs: &[Digest64], reward_openings: &[Vec<u8>]) -> Result<u64, String> {
        if reward_outputs.is_empty() && reward_openings.is_empty() {
            Ok(0)
        } else {
            Err("issuance rules are not defined; reward outputs refused".into())
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaymentReject {
    StatementTooLarge,
    ProofTooLarge,
    StatementDecode,
    NotCanonical,
    WrongChain,
    NullifierSpent,
    NullifierRepeated,
    /// Reference height above the parent or older than `payment_window`.
    ReferenceOutOfWindow,
    AnchorNotEligible,
    /// No suite `(protocol_version, proof_suite)` is registered and active at the block height.
    UnknownProofSuite,
    Proof(String),
    /// An aggregated payment breaks a rule of its own (`aggregate::AggregateReject`).
    Aggregated(aggregate::AggregateReject),
    /// The statement has the wrong form for this chain: a chain with note version 3 takes
    /// statements with an attachment field (possibly empty), any other chain those without.
    StatementVersion,
    /// The payment's attachment (registrations, burns) is refused (`registry`).
    Registration(RegistryReject),
    /// The public fee is below the fee floor of the payment's shape plus the registration
    /// burns of its attachment.
    FeeBelowFloor { needed: u64, fee: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LedgerError {
    UnknownParent,
    UnknownBlock,
    DuplicateBlock,
    KnownInvalid,
    AtOrBelowFinalized,
    /// The fork point is above the finalized height but below the height this node still holds
    /// undo data for (`prune_reorg_data`). A limit of this node, not finality.
    BelowReorgHorizon,
    BlockLimits,
    Rewards(String),
    Payment { index: usize, reason: PaymentReject },
    /// Stake transaction `index` of the block's stake section.
    Stake { index: usize, reason: StakeReject },
    /// Changing the stake verifier after blocks were connected.
    StakeVerifierLocked,
    /// Changing the payment suites after blocks were connected, or a duplicate / invalid suite.
    PaymentSuitesLocked,
    InvalidPaymentSuites(String),
    /// Changing the stake suites after blocks were connected, or a duplicate / invalid suite.
    StakeSuitesLocked,
    InvalidStakeSuites(String),
    Capacity,
    /// The block's aggregate section or its aggregated payments as a whole are refused.
    Aggregate(aggregate::AggregateReject),
    /// Changing the aggregation rules after blocks were connected.
    AggregationLocked,
    /// The block creates a note-tree leaf (reward output, payment output, bond leaf, exit output
    /// or claim note) whose commitment is already in the tree on this branch, or creates it twice.
    /// Two equal leaves open to one note, of which only one can ever be spent (a
    /// burning attack); honest commitments include a fresh serial and blinding, so they never
    /// collide.
    DuplicateCommitment(Digest64),
    FinalizeOutOfRange,
    HeightExhausted,
    /// Changing the finality rules after blocks were connected.
    FinalityLocked,
    InvalidFinality(String),
    /// Changing the note version or the registry rules after blocks or genesis outputs exist.
    RulesLocked,
    InvalidRules(String),
    Internal(&'static str),
    /// The archive below the reorganization horizon cannot be read or written.
    Archive(String),
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for LedgerError {}

impl LedgerError {
    /// Whether this refusal of a block is a fault of the block itself: a deterministic function
    /// of the block and its own ancestry under the chain's fixed rules, so every node reaches it
    /// and the block id may be remembered as invalid for good. Anything else (an unknown parent,
    /// finality reached by this node, an internal error) depends on the node and is never cached,
    /// or two nodes holding the same chain could refuse each other's blocks forever.
    pub fn is_block_fault(&self) -> bool {
        matches!(
            self,
            LedgerError::BlockLimits
                | LedgerError::Rewards(_)
                | LedgerError::Payment { .. }
                | LedgerError::Stake { .. }
                | LedgerError::Capacity
                | LedgerError::Aggregate(_)
                | LedgerError::DuplicateCommitment(_)
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accepted {
    /// The block extended the tip and is now the tip.
    Connected,
    /// The block extends another known block; stored for a later `reorganize_to`.
    StoredSideBranch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct HeightEntry {
    id: BlockId,
    note_root: Digest64,
    note_count: u64,
    origin_root: Digest64,
    origin_count: u64,
    nullifier_acc: Digest64,
    fees: u128,
    /// Epoch-model supply after this block: cumulative issuance (`<= ISSUANCE_CAP`, coinbase plus
    /// staking claims) and the open staking budgets `B_e` with their claims.
    supply: EpochSupplyState,
    /// Running digest of every stake transaction applied on this branch.
    stake_acc: Digest64,
}

crate::snap_struct!(HeightEntry { id, note_root, note_count, origin_root, origin_count, nullifier_acc, fees, supply, stake_acc });

impl HeightEntry {
    fn issued(&self) -> u64 {
        self.supply.cumulative_issued().atomic()
    }
}

/// Undo records that keep the tree frontiers from before their block: every
/// `UNDO_FRONTIER_EVERY`-th height and the oldest record. The others rebuild them from the
/// nearest older record by appending the leaves in between.
const UNDO_FRONTIER_EVERY: u64 = 32;

/// A leaf of both trees: note commitment, creation protocol version, origin kind.
type NewLeaf = (Digest64, u32, OriginKindClaim);

struct Undo {
    /// Note and origin frontiers before this block (see `UNDO_FRONTIER_EVERY`).
    frontiers: Option<Box<(CommitmentFrontier, OriginFrontier)>>,
    nullifiers: Vec<Digest64>,
    /// Leaves the block created, in order (removed from `commitments` on disconnect).
    created: Vec<NewLeaf>,
    stake: stake::StakeUndo,
    finality: finality::FinalityUndo,
    registry: registry::RegistryUndo,
    governance: governance::GovernanceUndo,
    accounts: accounts::AccountUndo,
}

crate::snap_struct!(Undo { frontiers, nullifiers, created, stake, finality, registry, governance, accounts });

struct StoredBlock {
    parent: BlockId,
    height: u64,
    /// Whether the stake section carries a vote batch (known while the body is not held).
    votes: bool,
    /// `None` once the body is dropped from memory (read back through the body source).
    held: Option<Box<Held>>,
}

crate::snap_struct!(StoredBlock { parent, height, votes } default { held });

struct Held {
    body: BlockBody,
    stake: Vec<StakeTx>,
    /// The body's digest form: statement and proof digests of every transaction.
    digest: BodyDigest,
}

impl StoredBlock {
    fn new(parent: BlockId, height: u64, body: BlockBody, stake: Vec<StakeTx>, digest: BodyDigest) -> Self {
        let votes = stake.iter().any(|t| t.kind == StakeKind::VoteBatch);
        Self { parent, height, votes, held: Some(Box::new(Held { body, stake, digest })) }
    }

    #[cfg(test)]
    fn body(&self) -> &BlockBody {
        &self.held.as_deref().expect("body held").body
    }

    fn heap_bytes(&self) -> usize {
        let Some(h) = &self.held else { return 0 };
        let b = &h.body;
        let txs: usize = b.payments.iter().map(|t| t.statement.capacity() + t.proof.capacity() + size_of::<PaymentTx>()).sum();
        let stake: usize = h.stake.iter().map(|t| t.statement.capacity() + t.proof.capacity() + size_of::<StakeTx>()).sum();
        let openings: usize = b.reward_openings.iter().map(|o| o.capacity() + 24).sum::<usize>() + b.aggregate.as_ref().map_or(0, |a| a.root_proof.capacity());
        let d = &h.digest;
        let digests = (d.reward_outputs.capacity() + d.reward_openings.capacity()) * 64 + (d.payments.capacity() + d.stake.capacity()) * size_of::<TxDigest>();
        size_of::<Held>() + txs + stake + openings + b.reward_outputs.capacity() * 64 + digests
    }
}

impl Undo {
    fn heap_bytes(&self) -> usize {
        let frontiers = if self.frontiers.is_some() { size_of::<(CommitmentFrontier, OriginFrontier)>() } else { 0 };
        size_of::<Undo>() + frontiers + self.nullifiers.capacity() * size_of::<Digest64>() + self.created.capacity() * size_of::<NewLeaf>()
    }
}

/// [`Ledger::memory`]: approximate bytes, counts where named so.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LedgerMemory {
    /// Blocks known by id (count), and those holding a body (count).
    pub blocks: usize,
    pub bodies_held: usize,
    pub block_map: usize,
    pub bodies: usize,
    pub chain: usize,
    pub undo_records: usize,
    pub undo: usize,
    pub nullifiers: usize,
    pub commitments: usize,
    pub facts: usize,
    pub archive_cache: usize,
}

/// Facts kept per generation of [`FactCache`]; two generations at most (about 8 MiB).
pub const FACT_CACHE_GENERATION: usize = 1 << 16;

/// A bounded set of verified facts. Facts are only a cache: a fact that was
/// dropped is verified again. Two generations give least-recently-used eviction without
/// per-entry bookkeeping: when the current one fills it becomes the previous one, the old
/// previous is dropped, and a fact found in the previous generation is moved back.
#[derive(Default)]
pub struct FactCache {
    current: HashSet<Digest64>,
    previous: HashSet<Digest64>,
}

impl FactCache {
    pub fn contains(&mut self, fact: &Digest64) -> bool {
        if self.current.contains(fact) {
            return true;
        }
        if self.previous.remove(fact) {
            self.insert(*fact);
            return true;
        }
        false
    }

    pub fn insert(&mut self, fact: Digest64) {
        if self.current.len() >= FACT_CACHE_GENERATION {
            self.previous = std::mem::take(&mut self.current);
        }
        self.current.insert(fact);
    }

    pub fn len(&self) -> usize {
        self.current.len() + self.previous.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

pub struct Ledger {
    params: ChainParams,
    /// Payment verifier registry (AG-1); `Ledger::new` registers its verifier as suite 1,
    /// active from height 0 with no sunset.
    suites: Vec<PaymentSuite>,
    rewards: Box<dyn RewardPolicy>,
    /// Stake suite 1 (AG-1): network.json `staking_proofs`, dev-native, or none.
    stake_verifier: Box<dyn StakeProofVerifier>,
    /// Stake suites >= 2 (`set_stake_suites`); empty by default.
    stake_suites: Vec<StakeSuite>,
    /// Aggregated payments (`set_aggregation`); `None`: refused.
    aggregation: Option<aggregate::AggregationRules>,
    blocks: HashMap<BlockId, StoredBlock>,
    /// Every held block that is or may be off the active chain, by height: what
    ///  looks at. Active blocks leave it there and come back when disconnected.
    side: BTreeSet<(u64, BlockId)>,
    invalid: HashSet<BlockId>,
    /// Active branch from height `base` on (index = height - base); older entries are archived.
    chain: VecDeque<HeightEntry>,
    base: u64,
    genesis: BlockId,
    archive: Option<Box<archived::Archived>>,
    /// Undo data for active blocks above `reorg_base`, oldest first.
    undo: VecDeque<Undo>,
    finalized: u64,
    /// Lowest height the active chain can be disconnected to (`>= finalized`).
    reorg_base: u64,
    /// Consensus depth rule for anchor finality (`set_finality_depth`); `None`: only
    /// checkpoint finality (or genesis) makes a note root final for anchors.
    finality_depth: Option<u64>,
    notes: CommitmentFrontier,
    origins: OriginFrontier,
    nullifiers: HashSet<Digest64>,
    /// Every note-tree leaf on the active branch (duplicate-commitment rule).
    commitments: HashSet<Digest64>,
    /// Exact (statement, proof, context) triples already verified. Reuse is allowed by the spec's
    /// exact-key rule; every state predicate is still rechecked.
    proof_facts: FactCache,
    /// Stake registry, vote nullifiers, slashes and tallies of the active branch.
    stake: stake::StakeState,
    /// Verified (kind, statement, proof, context) stake facts and vote signature facts (shared
    /// by admission and blocks).
    stake_facts: std::sync::Mutex<FactCache>,
    /// Staking-checkpoint finality rules (S2a); `None`: off.
    finality_params: Option<finality::FinalityParams>,
    /// Session-key registry, justification, tallies and ejections of the active branch.
    fin: finality::FinalityState,
    /// Encoding version of the notes this chain creates (2, or 3 with `set_note_version`).
    /// The ledger never sees an opening; it writes this version into every origin record, and
    /// the payment proof requires the spent note's opening to have it.
    note_version: u16,
    /// Address registry rules (`set_registry`); `None`: no registry.
    registry_params: Option<RegistryParams>,
    /// Free registration rules (`set_free_registration`); `None`: none on this chain.
    free_registration: Option<freereg::FreeRegParams>,
    fee_floor: Option<FeeFloor>,
    account_params: Option<accounts::RewardAccountParams>,
    accounts: accounts::AccountState,
    /// Consensus size limits (`set_block_limits`).
    limits: BlockLimits,
    /// Registered capabilities of the active branch.
    registry: registry::RegistryState,
    /// Governance key set and payload policy (`set_governance`); `None`: no registry updates.
    governance: Option<(governance::GovernanceParams, Box<dyn governance::GovernancePolicy>)>,
    /// Registry updates of the active branch.
    gov: governance::GovernanceState,
    /// Body source and how many active blocks below the tip keep their body
    /// (`set_body_source`); `None`: every body stays in memory.
    bodies: Option<(Box<dyn BodySource>, u64)>,
    /// Entries of the block being connected (`record_epochs`); `None`: not recording.
    epoch_trace: std::sync::Mutex<Option<Vec<epoch::EpochEntry>>>,
    /// Entries of the connected blocks by height, kept until `forget_epoch_blocks_below`.
    epoch_log: BTreeMap<u64, epoch::EpochBlock>,
    /// Blocks off the active chain that may hold a body (side blocks, branches left by a
    /// reorganization); dropped with the active ones at the same height.
    loose: Vec<BlockId>,
    /// First height that commits to its parent's state (`commitment`); `None`: never.
    commit_from: Option<u64>,
    /// Block history over the active chain (`history`).
    history: history::History,
    /// The commitment each active block from `base` on carries (zero below `commit_from`).
    commits: VecDeque<Digest64>,
    /// The state after each of the newest active blocks, from `commit_from - 1` on.
    states: VecDeque<commitment::ChainState>,
    /// The state of the tip, once computed.
    tip_record: Option<commitment::ChainState>,
    /// Commitments of the states after blocks that were connected and are no longer active.
    side_states: HashMap<BlockId, Digest64>,
    /// A trial connection could not go back to the previous tip: the ledger refuses all work.
    stranded: bool,
    /// Failures injected into the way back of a trial connection.
    #[cfg(test)]
    fail_way_back: u8,
}

impl Ledger {
    /// Create the chain with an empty genesis block (no subsidy, no payments) at height 0, final.
    pub fn new(
        params: ChainParams,
        genesis_header: [u8; 64],
        verifier: Box<dyn PaymentProofVerifier>,
        rewards: Box<dyn RewardPolicy>,
    ) -> Self {
        let body = BlockBody { header_commitment: genesis_header, reward_outputs: vec![], payments: vec![], reward_openings: vec![], aggregate: None };
        let id = block_id(&NO_PARENT, 0, &body);
        let chain_id = params.chain_id;
        let stake_acc = hash(b"z0.ledger.stake-acc.genesis.v1", &[&params.chain_id]);
        let notes = CommitmentFrontier::new(params.chain_id);
        let origins = OriginFrontier::new(params.chain_id);
        let entry = HeightEntry {
            id,
            note_root: notes.snapshot().root(),
            note_count: 0,
            origin_root: origins.snapshot().root(),
            origin_count: 0,
            nullifier_acc: hash(b"z0.ledger.nullifier-acc.genesis.v1", &[&params.chain_id]),
            fees: 0,
            supply: EpochSupplyState::genesis(),
            stake_acc,
        };
        let mut blocks = HashMap::new();
        let digest = BodyDigest::of(&body, &[]);
        blocks.insert(id, StoredBlock::new(NO_PARENT, 0, body, vec![], digest));
        Self {
            suites: vec![PaymentSuite {
                suite: DEFAULT_PROOF_SUITE,
                protocol_version: params.protocol_version,
                activation_height: 0,
                sunset_height: None,
                verifier,
            }],
            params,
            rewards,
            stake_verifier: Box::new(NoStakeVerifier),
            stake_suites: Vec::new(),
            aggregation: None,
            blocks,
            side: BTreeSet::new(),
            invalid: HashSet::new(),
            chain: VecDeque::from([entry]),
            base: 0,
            genesis: id,
            archive: None,
            undo: VecDeque::new(),
            finalized: 0,
            reorg_base: 0,
            finality_depth: None,
            notes,
            origins,
            nullifiers: HashSet::new(),
            commitments: HashSet::new(),
            proof_facts: FactCache::default(),
            stake: stake::StakeState::default(),
            stake_facts: std::sync::Mutex::new(FactCache::default()),
            finality_params: None,
            fin: finality::FinalityState::default(),
            note_version: RECIPIENT_NOTE_VERSION,
            registry_params: None,
            free_registration: None,
            fee_floor: None,
            account_params: None,
            accounts: accounts::AccountState::default(),
            registry: registry::RegistryState::new(chain_id),
            limits: BlockLimits::default(),
            governance: None,
            gov: governance::GovernanceState::default(),
            bodies: None,
            epoch_trace: std::sync::Mutex::new(None),
            epoch_log: BTreeMap::new(),
            loose: Vec::new(),
            commit_from: None,
            history: history::History::new(&id),
            commits: VecDeque::from([[0; 64]]),
            states: VecDeque::new(),
            tip_record: None,
            side_states: HashMap::new(),
            stranded: false,
            #[cfg(test)]
            fail_way_back: 0,
        }
    }

    /// Hold the bodies of the `keep` newest heights only (active and side blocks); read the others
    /// back from `source` when a reorganization connects them again. Validation is unchanged: a
    /// body read back must hash to its block id, and one that cannot be read refuses the
    /// reorganization without marking any block invalid.
    pub fn set_body_source(&mut self, source: Box<dyn BodySource>, keep: u64) {
        self.bodies = Some((source, keep));
        self.drop_bodies_below(self.tip_height().saturating_sub(keep));
    }

    /// Record the entries epoch roots attest (`epoch::EpochBlock`) for every block connected
    /// from now on, or stop and forget them.
    pub fn record_epochs(&mut self, on: bool) {
        *self.epoch_trace.get_mut().unwrap_or_else(|e| e.into_inner()) = on.then(Vec::new);
        if !on {
            self.epoch_log.clear();
        }
    }

    /// The recorded blocks of heights `start..end` on the active branch (genesis has no
    /// entries), or `None` if any of them was not recorded.
    pub fn epoch_blocks(&self, start: u64, end: u64) -> Option<Vec<epoch::EpochBlock>> {
        (start..end)
            .map(|h| match h {
                0 => Some(epoch::EpochBlock { height: 0, id: self.genesis_id(), entries: vec![] }),
                _ => self.epoch_log.get(&h).filter(|b| self.block_at(h) == Some(b.id)).cloned(),
            })
            .collect()
    }

    /// Forget the recorded blocks below `height`.
    pub fn forget_epoch_blocks_below(&mut self, height: u64) {
        self.epoch_log = self.epoch_log.split_off(&height);
    }

    fn trace_epoch_entry(&self, entry: impl FnOnce() -> epoch::EpochEntry) {
        if let Some(trace) = self.epoch_trace.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            trace.push(entry());
        }
    }

    /// Drop the bodies of active blocks at heights `1..=height` that still hold one.
    fn drop_bodies_below(&mut self, height: u64) {
        if self.bodies.is_none() {
            return;
        }
        for h in (self.base.max(1)..=height.min(self.tip_height())).rev() {
            let id = self.chain[(h - self.base) as usize].id;
            match self.blocks.get_mut(&id) {
                Some(b) if b.held.is_some() => b.held = None,
                _ => break,
            }
        }
        let blocks = &mut self.blocks;
        self.loose.retain(|id| match blocks.get_mut(id) {
            Some(b) if b.height <= height => {
                b.held = None;
                false
            }
            Some(_) => true,
            None => false,
        });
    }

    /// The body of a block that dropped it, checked against its id.
    fn restore_body(&mut self, id: &BlockId) -> Result<(), LedgerError> {
        let Some(b) = self.blocks.get(id).filter(|b| b.held.is_none()) else { return Ok(()) };
        let (parent, height) = (b.parent, b.height);
        let (body, stake, digest) = self.bodies.as_ref().and_then(|(s, _)| s.load(id)).ok_or(LedgerError::Internal("block body not available"))?;
        if block_id_of_digest(&parent, height, &digest) != *id {
            return Err(LedgerError::Internal("block body read back does not match its id"));
        }
        if let Some(b) = self.blocks.get_mut(id) {
            *b = StoredBlock::new(parent, height, body, stake, digest);
        }
        Ok(())
    }

    /// The encoding version of the notes this chain creates: 2 (the default) or 3 (version 3
    /// capabilities, openings with a subaddress tag). Only before the first block and before
    /// genesis outputs exist: it is part of the validation rules a replay must reproduce.
    pub fn set_note_version(&mut self, version: u16) -> Result<(), LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 || self.chain[0].origin_count != 0 {
            return Err(LedgerError::RulesLocked);
        }
        if version != RECIPIENT_NOTE_VERSION && version != z0_relation::TAGGED_NOTE_VERSION {
            return Err(LedgerError::InvalidRules(format!("note version {version}")));
        }
        self.note_version = version;
        Ok(())
    }

    pub fn note_version(&self) -> u16 {
        self.note_version
    }

    /// The full reward openings of a block's `reward_openings`, in the same order.
    ///
    /// On a chain with note version 2 they are the block's bytes (which must be full openings;
    /// the policy parses them). On a chain with note version 3 a block carries the compact forms
    /// (`issuance::CompactRewardOpening`): a fixed recipient (development, founder, launch
    /// reserve) is implied, so its opening must have the implied form and its capability comes
    /// from the reward policy; the miner is named by a registered handle or, when its address is
    /// not registered, by the full opening. A block with several miner notes names each by
    /// handle; a chain with note version 2 has one miner note at most. The expanded openings
    /// are what the reward policy checks, so amounts, order and recipients follow the same rules
    /// in every form.
    ///
    /// Also what RPC serves for a stored block: the registry only grows along a chain, so a
    /// handle that resolved when the block was accepted resolves to the same capability later.
    pub fn expand_reward_openings(&self, openings: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, LedgerError> {
        let (notes, _, claims) = self.split_reward_openings(openings)?;
        let mut out = self.expand_note_openings(&notes)?;
        // A claim's note, as the full opening of its reward output under the role `Claim`.
        // Credits have no note.
        for (handle, amount, serial, blinding) in claims {
            let entry = self.registry.get(&handle).ok_or_else(|| LedgerError::Rewards("a reward claim names a handle that is not registered".into()))?;
            out.push(issuance::RewardOpening { role: issuance::RewardRole::Claim, capability: entry.capability.clone(), amount, serial, blinding }.to_bytes());
        }
        Ok(out)
    }

    /// How many of a block's reward outputs, counted from the end, are claim notes
    /// (`accounts`): ordinary notes, spendable without the reward maturity.
    pub fn reward_claim_count(&self, openings: &[Vec<u8>]) -> usize {
        self.split_reward_openings(openings).map_or(0, |(_, _, claims)| claims.len())
    }

    /// The credits a block pays, as (handle, atoms).
    pub fn reward_credit_openings(&self, openings: &[Vec<u8>]) -> Vec<(z0_relation::RegistryHandle, u64)> {
        self.split_reward_openings(openings).map(|(_, credits, _)| credits).unwrap_or_default()
    }

    /// `expand_reward_openings` for the note openings of a block.
    fn expand_note_openings(&self, openings: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, LedgerError> {
        use issuance::{CompactRewardOpening as C, RewardOpening, RewardRole};
        let refuse = |why: &str| LedgerError::Rewards(why.to_string());
        if self.note_version != z0_relation::TAGGED_NOTE_VERSION {
            if !self.rewards.splits_miner_reward() {
                return Ok(openings.to_vec());
            }
            let miners = openings.iter().filter(|raw| RewardOpening::from_bytes(raw).is_ok_and(|o| o.role == RewardRole::Miner)).count();
            if miners > 1 {
                return Err(refuse("several miner notes in one block need a chain with note version 3"));
            }
            return Ok(openings.to_vec());
        }
        let mut out = Vec::with_capacity(openings.len());
        // Several miner notes are all named by handle: a block never carries more than one
        // capability.
        let (mut miners, mut full_miners) = (0, 0);
        for raw in openings {
            let full = match C::from_bytes(raw).map_err(LedgerError::Rewards)? {
                C::Full(o) if o.role == RewardRole::Miner => {
                    full_miners += 1;
                    o
                }
                C::Full(_) => return Err(refuse("on this chain only the miner's reward opening carries a capability; the others are implied")),
                C::Implied { role, slot, amount, serial, blinding } => {
                    let capability = self.rewards.fixed_capability(role, slot).ok_or_else(|| refuse("no capability is fixed for this reward role and slot"))?;
                    RewardOpening { role, capability, amount, serial, blinding }
                }
                C::ByHandle { handle, amount, serial, blinding } => {
                    let entry = self.registry.get(&handle).ok_or_else(|| refuse("the miner's handle is not registered"))?;
                    RewardOpening { role: RewardRole::Miner, capability: entry.capability.clone(), amount, serial, blinding }
                }
                C::Credit { .. } | C::Claim { .. } => return Err(refuse("this chain has no reward accounts")),
            };
            miners += usize::from(full.role == RewardRole::Miner);
            out.push(full.to_bytes());
        }
        if miners > 1 && full_miners > 0 && self.rewards.splits_miner_reward() {
            return Err(refuse("a block with several miner notes names every miner by its registered handle"));
        }
        Ok(out)
    }

    /// The capability of the first miner opening a block carries in full, on a chain with note
    /// version 3: the one the block registers for free (`registry`, miner registration).
    fn miner_capability_in_full(&self, openings: &[Vec<u8>]) -> Option<z0_relation::RecipientCapability> {
        use issuance::{CompactRewardOpening as C, RewardRole};
        if self.note_version != z0_relation::TAGGED_NOTE_VERSION {
            return None;
        }
        let capability = openings.iter().find_map(|raw| match C::from_bytes(raw) {
            Ok(C::Full(o)) if o.role == RewardRole::Miner => Some(o.capability),
            _ => None,
        })?;
        z0_relation::RecipientCapability::from_bytes(&capability, self.params.chain_id).ok()
    }

    /// The form a block of this chain carries for template-built full openings
    /// (`SplitIssuance` / `EmissionIssuance` `rewards_for...`). A chain with note version 2:
    /// unchanged. A chain with note version 3: fixed recipients become implied, and the miner is
    /// named by handle when its capability is registered. The reward outputs do not change.
    pub fn compact_reward_openings(&self, openings: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        use issuance::{CompactRewardOpening as C, RewardOpening, RewardRole, FIXED_REWARD_SLOTS};
        if self.note_version != z0_relation::TAGGED_NOTE_VERSION {
            return openings;
        }
        openings
            .into_iter()
            .map(|raw| {
                let Ok(o) = RewardOpening::from_bytes(&raw) else { return raw };
                if o.role == RewardRole::Miner {
                    let Ok(capability) = z0_relation::RecipientCapability::from_bytes(&o.capability, self.params.chain_id) else { return raw };
                    let handle = capability.registry_handle();
                    return match self.registry.get(&handle) {
                        Some(entry) if entry.capability == o.capability => {
                            C::ByHandle { handle, amount: o.amount, serial: o.serial, blinding: o.blinding }.to_bytes()
                        }
                        _ => raw,
                    };
                }
                match FIXED_REWARD_SLOTS.into_iter().find(|s| self.rewards.fixed_capability(o.role, *s).as_deref() == Some(o.capability.as_slice())) {
                    Some(slot) => C::Implied { role: o.role, slot, amount: o.amount, serial: o.serial, blinding: o.blinding }.to_bytes(),
                    None => raw,
                }
            })
            .collect()
    }

    /// On a chain with note version 3 every reward note is a version 3 note. A reward note's
    /// version is that of the capability in its opening (`issuance::RewardOpening`), so every
    /// reward opening must pay a version 3 capability: the origin record says version 3, and
    /// a version 2 note under it could never be spent. Chains with note version 2 are not
    /// checked here and keep their rules exactly.
    fn check_reward_note_versions(&self, openings: &[Vec<u8>]) -> Result<(), LedgerError> {
        if self.note_version != z0_relation::TAGGED_NOTE_VERSION {
            return Ok(());
        }
        for raw in openings {
            let opening = issuance::RewardOpening::from_bytes(raw).map_err(LedgerError::Rewards)?;
            let capability = z0_relation::RecipientCapability::from_bytes(&opening.capability, self.params.chain_id)
                .map_err(|e| LedgerError::Rewards(format!("reward capability: {e:?}")))?;
            if capability.version() != z0_relation::TAGGED_CAPABILITY_VERSION {
                return Err(LedgerError::Rewards("this chain pays rewards to version 3 capabilities only".into()));
            }
        }
        Ok(())
    }

    /// Turn the address registry on (docs/short-addresses.md). Only before the first block.
    /// Registered capabilities are version 3, so the chain's note version must be 3.
    pub fn set_registry(&mut self, params: RegistryParams) -> Result<(), LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 {
            return Err(LedgerError::RulesLocked);
        }
        if self.note_version != z0_relation::TAGGED_NOTE_VERSION {
            return Err(LedgerError::InvalidRules("the registry needs note version 3".into()));
        }
        if params.max_per_block == 0 || params.max_per_block as usize > MAX_BLOCK_REGISTRATIONS {
            return Err(LedgerError::InvalidRules(format!("registrations per block must be 1..={MAX_BLOCK_REGISTRATIONS}")));
        }
        self.registry_params = Some(params);
        Ok(())
    }

    pub fn registry_params(&self) -> Option<&RegistryParams> {
        self.registry_params.as_ref()
    }

    /// Allow free registrations (`freereg`) from `params.activation_height`. Only before the
    /// first block, on a chain with the address registry.
    pub fn set_free_registration(&mut self, params: freereg::FreeRegParams) -> Result<(), LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 {
            return Err(LedgerError::RulesLocked);
        }
        if self.registry_params.is_none() {
            return Err(LedgerError::InvalidRules("free registration needs the address registry".into()));
        }
        if params.target == 0 || !(8..=(1 << 20)).contains(&params.memory_kib) {
            return Err(LedgerError::InvalidRules("free registration: target above 0 and memory 8 KiB to 1 GiB".into()));
        }
        self.free_registration = Some(params);
        Ok(())
    }

    pub fn free_registration(&self) -> Option<&freereg::FreeRegParams> {
        self.free_registration.as_ref()
    }

    /// The work of the free registration `tx`, to be checked without the ledger: for one whose
    /// work the next block would look at and that has not been checked yet.
    pub fn free_registration_work(&self, tx: &StakeTx) -> Option<freereg::WorkCheck> {
        let height = self.tip_height() + 1;
        let params = self.free_registration.filter(|p| p.active_at(height))?;
        self.registry_params.filter(|p| height >= p.activation_height)?;
        if tx.kind != StakeKind::FreeRegistration || !freereg::well_formed(tx) {
            return None;
        }
        let statement = &tx.statement[..];
        let reg = freereg::FreeRegistration::from_bytes(statement)?;
        let capability = z0_relation::RecipientCapability::from_bytes(&reg.capability, self.params.chain_id).ok()?;
        if capability.version() != z0_relation::TAGGED_CAPABILITY_VERSION || capability.to_bytes() != reg.capability || self.registry.get(&capability.registry_handle()).is_some() {
            return None;
        }
        if reg.anchor_height >= height || height - reg.anchor_height > freereg::ANCHOR_WINDOW {
            return None;
        }
        let anchor_id = self.block_at(reg.anchor_height)?;
        let fact = freereg::fact(&anchor_id, statement);
        if self.stake_facts.lock().map(|mut f| f.contains(&fact)).unwrap_or(false) {
            return None;
        }
        Some(freereg::WorkCheck { memory_kib: params.memory_kib, target: params.target, chain_id: self.params.chain_id, anchor_id, capability: reg.capability, nonce: reg.nonce, fact })
    }

    /// `check` held: the admission of its registration does not evaluate the work again.
    pub fn free_registration_work_held(&self, check: &freereg::WorkCheck) {
        if let Ok(mut f) = self.stake_facts.lock() {
            f.insert(check.fact);
        }
    }

    /// Check one free registration statement for a block at `height` (parent = tip) against
    /// the branch and the block's earlier free registrations `staged`. Returns its entry.
    pub(crate) fn stage_free_registration(
        &self,
        height: u64,
        statement: &[u8],
        staged: &[(z0_relation::RegistryHandle, Vec<u8>)],
    ) -> Result<(z0_relation::RegistryHandle, Vec<u8>), freereg::FreeRegReject> {
        use freereg::FreeRegReject as R;
        let params = self.free_registration.filter(|p| p.active_at(height)).ok_or(R::NotActive)?;
        self.registry_params.filter(|p| height >= p.activation_height).ok_or(R::NotActive)?;
        let reg = freereg::FreeRegistration::from_bytes(statement).ok_or(R::Decode)?;
        let capability = z0_relation::RecipientCapability::from_bytes(&reg.capability, self.params.chain_id).map_err(|_| R::Decode)?;
        if capability.version() != z0_relation::TAGGED_CAPABILITY_VERSION || capability.to_bytes() != reg.capability {
            return Err(R::Decode);
        }
        let handle = capability.registry_handle();
        if self.registry.get(&handle).is_some() {
            return Err(R::AlreadyRegistered);
        }
        if staged.iter().any(|(h, _)| *h == handle) {
            return Err(R::RepeatedInBlock);
        }
        if staged.len() >= freereg::MAX_BLOCK_FREE_REGISTRATIONS {
            return Err(R::TooManyInBlock);
        }
        if reg.anchor_height >= height || height - reg.anchor_height > freereg::ANCHOR_WINDOW {
            return Err(R::AnchorOutOfWindow);
        }
        let anchor_id = self.block_at(reg.anchor_height).ok_or(R::AnchorOutOfWindow)?;
        let fact = freereg::fact(&anchor_id, statement);
        if !self.stake_facts.lock().map(|mut f| f.contains(&fact)).unwrap_or(false) {
            let value = freereg::work_value(params.memory_kib, &self.params.chain_id, &anchor_id, &reg.capability, reg.nonce).map_err(|_| R::Work)?;
            if value >= params.target {
                return Err(R::Work);
            }
            if let Ok(mut f) = self.stake_facts.lock() {
                f.insert(fact);
            }
        }
        Ok((handle, reg.capability))
    }

    /// Set the fee floor of payments. Only before the first block. The floor is burned, and
    /// burns are counted on a chain with note version 3.
    pub fn set_fee_floor(&mut self, floor: FeeFloor) -> Result<(), LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 {
            return Err(LedgerError::RulesLocked);
        }
        if self.note_version != z0_relation::TAGGED_NOTE_VERSION {
            return Err(LedgerError::InvalidRules("the fee floor needs note version 3".into()));
        }
        // No shape a statement can have may overflow.
        if floor.of(MAX_STATEMENT_BYTES, MAX_STATEMENT_BYTES).is_none() {
            return Err(LedgerError::InvalidRules("fee floor too large".into()));
        }
        self.fee_floor = Some(floor);
        Ok(())
    }

    pub fn fee_floor(&self) -> Option<&FeeFloor> {
        self.fee_floor.as_ref()
    }

    /// Turn on reward accounts (`accounts`). Only before the first block, on a chain with a
    /// registry (credits and claims name handles) whose reward policy splits the miner reward.
    pub fn set_reward_accounts(&mut self, params: accounts::RewardAccountParams) -> Result<(), LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 {
            return Err(LedgerError::RulesLocked);
        }
        if self.registry_params.is_none() || !self.rewards.splits_miner_reward() {
            return Err(LedgerError::InvalidRules("reward accounts need the address registry and a policy that splits the miner reward".into()));
        }
        if params.maturity_blocks == 0 {
            return Err(LedgerError::InvalidRules("reward account maturity must be positive".into()));
        }
        self.account_params = Some(params);
        Ok(())
    }

    pub fn reward_account_params(&self) -> Option<&accounts::RewardAccountParams> {
        self.account_params.as_ref()
    }

    /// The unclaimed credits of `handle` on the active branch as (height, atoms), oldest first.
    pub fn reward_credits(&self, handle: &z0_relation::RegistryHandle) -> Vec<(u64, u64)> {
        self.accounts.credits(handle)
    }

    /// What a claim of `handle` in the next block pays (0: nothing to claim).
    pub fn claimable_reward(&self, handle: &z0_relation::RegistryHandle) -> u64 {
        self.account_params.map_or(0, |p| self.accounts.mature(handle, self.tip_height() + 1, &p))
    }

    /// A claim of `handle` for the next block as (reward output, opening), or `None` when the
    /// account has nothing mature. Serial and blinding come from `seed`, which must be unique
    /// per block (the parent id).
    pub fn claim_for_template(&self, handle: &z0_relation::RegistryHandle, seed: &[u8]) -> Option<(Digest64, Vec<u8>)> {
        let amount = self.claimable_reward(handle);
        let entry = self.registry.get(handle)?;
        if amount == 0 {
            return None;
        }
        let part = |tag: &[u8]| -> [u8; 32] { hash(b"z0.ledger.reward-claim.v1", &[tag, &handle[..], seed])[..32].try_into().unwrap() };
        let (serial, blinding) = (part(b"serial"), part(b"blinding"));
        let note = issuance::RewardOpening { role: issuance::RewardRole::Miner, capability: entry.capability.clone(), amount, serial, blinding };
        let output = note.commitment(self.params.chain_id, self.params.protocol_version).ok()?;
        Some((output, issuance::CompactRewardOpening::Claim { handle: *handle, amount, serial, blinding }.to_bytes()))
    }

    /// Reward account totals on the active branch: (credited, claimed, outstanding) atoms.
    pub fn reward_account_totals(&self) -> (u64, u64, u64) {
        (self.accounts.credited(), self.accounts.claimed(), self.accounts.outstanding())
    }

    /// The reward openings of a block by kind: the note openings as carried, the credits
    /// (handle, atoms) and the claims (handle, atoms, serial, blinding). On a chain with reward
    /// accounts the order is notes, credits, claims. Without them everything is a note opening.
    #[allow(clippy::type_complexity)]
    fn split_reward_openings(
        &self,
        openings: &[Vec<u8>],
    ) -> Result<(Vec<Vec<u8>>, Vec<(z0_relation::RegistryHandle, u64)>, Vec<(z0_relation::RegistryHandle, u64, [u8; 32], [u8; 32])>), LedgerError> {
        use issuance::CompactRewardOpening as C;
        let (mut notes, mut credits, mut claims) = (Vec::new(), Vec::new(), Vec::new());
        if self.account_params.is_none() {
            return Ok((openings.to_vec(), credits, claims));
        }
        let order = || LedgerError::Rewards("reward openings come as notes, then credits, then claims".into());
        for raw in openings {
            match raw.first() {
                Some(&5) | Some(&6) => match C::from_bytes(raw).map_err(LedgerError::Rewards)? {
                    C::Credit { handle, amount } if claims.is_empty() => credits.push((handle, amount)),
                    C::Claim { handle, amount, serial, blinding } => claims.push((handle, amount, serial, blinding)),
                    _ => return Err(order()),
                },
                _ if credits.is_empty() && claims.is_empty() => notes.push(raw.clone()),
                _ => return Err(order()),
            }
        }
        Ok((notes, credits, claims))
    }

    /// The atoms a payment with this statement burns as its fee floor (0 on a chain without
    /// one).
    pub fn payment_fee_floor(&self, statement: &PaymentStatement) -> u64 {
        self.fee_floor.and_then(|f| f.of(statement.input_nullifiers.len(), statement.outputs.len())).unwrap_or(0)
    }

    /// Consensus size limits (block bytes, proof bytes per suite). Only before the first block.
    pub fn set_block_limits(&mut self, limits: BlockLimits) -> Result<(), LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 {
            return Err(LedgerError::RulesLocked);
        }
        if limits.max_block_bytes == Some(0) || limits.payment_proof_bytes.iter().chain(&limits.stake_proof_bytes).any(|(_, n)| *n == 0) {
            return Err(LedgerError::InvalidRules("size limits must be positive".into()));
        }
        self.limits = limits;
        Ok(())
    }

    pub fn block_limits(&self) -> &BlockLimits {
        &self.limits
    }

    /// Signed registry updates (`governance`): the genesis key set, threshold and delay,
    /// and the policy that checks the payloads the ledger does not interpret. Only before the
    /// first block.
    pub fn set_governance(
        &mut self,
        params: governance::GovernanceParams,
        policy: Box<dyn governance::GovernancePolicy>,
    ) -> Result<(), LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 {
            return Err(LedgerError::RulesLocked);
        }
        params.validate().map_err(LedgerError::InvalidRules)?;
        self.governance = Some((params, policy));
        Ok(())
    }

    pub fn governance_params(&self) -> Option<&governance::GovernanceParams> {
        self.governance.as_ref().map(|(p, _)| p)
    }

    /// Registry updates of the active branch.
    pub fn governance_state(&self) -> &governance::GovernanceState {
        &self.gov
    }

    /// The context registry updates are signed in.
    pub fn governance_context(&self) -> z0_crypto::Context {
        governance::signing_context(&self.params.chain_id, self.params.protocol_version, &self.params.validation_tag)
    }

    /// `state` after the registry updates of a block at `height`, every rule checked (a
    /// per-branch view for headers checked before the ledger connects them).
    pub fn governance_after(
        &self,
        state: &governance::GovernanceState,
        height: u64,
        stake: &[StakeTx],
    ) -> Result<governance::GovernanceState, governance::GovernanceReject> {
        if !stake.iter().any(|t| t.kind == StakeKind::RegistryUpdate) {
            return Ok(state.clone());
        }
        let (params, policy) = self.governance.as_ref().ok_or(governance::GovernanceReject::NotEnabled)?;
        state.after_block(params, &self.governance_context(), policy.as_ref(), height, stake)
    }

    pub(crate) fn stage_governance(
        &self,
        height: u64,
        tx: &StakeTx,
        staged: &[governance::UpdateRecord],
    ) -> Result<governance::UpdateRecord, governance::GovernanceReject> {
        let (params, policy) = self.governance.as_ref().ok_or(governance::GovernanceReject::NotEnabled)?;
        governance::check_transport(tx)?;
        self.gov.check(params, &self.governance_context(), policy.as_ref(), height, &tx.statement, staged)
    }

    /// The capability registered under `handle` on the active branch.
    pub fn registered(&self, handle: &z0_relation::RegistryHandle) -> Option<&RegistryEntry> {
        self.registry.get(handle)
    }

    /// Number of registered capabilities and the root of their tree.
    pub fn registry_snapshot(&self) -> (u64, Digest64) {
        (self.registry.len(), self.registry.root())
    }

    /// Every registered capability whose handle starts with the 12 bits `bucket` (0..4096),
    /// ascending by handle: what a light wallet downloads instead of asking for one handle.
    pub fn registry_bucket(&self, bucket: u16) -> Vec<(z0_relation::RegistryHandle, RegistryEntry)> {
        let mut out: Vec<_> = self
            .registry
            .iter()
            .filter(|(h, _)| (u16::from(h[0]) << 4 | u16::from(h[1] >> 4)) == bucket)
            .map(|(h, e)| (*h, e.clone()))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// The statement form this chain takes and the attachment rules, for one payment of a
    /// block at `height`, staged on top of what `stage` holds of that block.
    fn stage_attachment(&self, tx: &PaymentTx, statement: &PaymentStatement, height: u64, stage: &mut registry::RegistryStage) -> Result<(), PaymentReject> {
        let attachments = self.note_version == z0_relation::TAGGED_NOTE_VERSION;
        if statement.attachment.is_some() != attachments {
            return Err(PaymentReject::StatementVersion);
        }
        let burned_before = stage.fee_burned;
        if let Some(attachment) = statement.attachment.as_deref().filter(|a| !a.is_empty()) {
            let commitments: Vec<Digest64> = statement.outputs.iter().map(|o| o.commitment).collect();
            let payment = registry::AttachedPayment {
                id: payment_id(tx),
                creation_version: statement.protocol_version,
                fee: statement.native_fee.atomic(),
                outputs: &commitments,
            };
            self.registry
                .stage(self.registry_params.as_ref(), attachments, self.params.chain_id, height, attachment, &payment, stage)
                .map_err(PaymentReject::Registration)?;
        }
        if self.fee_floor.is_some() {
            // The fee covers the registration burns staged just now and the floor.
            let (fee, floor) = (statement.native_fee.atomic(), self.payment_fee_floor(statement));
            let needed = (stage.fee_burned - burned_before).checked_add(floor).unwrap_or(u64::MAX);
            if fee < needed {
                return Err(PaymentReject::FeeBelowFloor { needed, fee });
            }
            stage.add_fee_floor(floor).ok_or(PaymentReject::FeeBelowFloor { needed: u64::MAX, fee })?;
        }
        Ok(())
    }

    /// Whether `tx` (whose parsed statement is `statement`) passes the statement form and
    /// attachment rules as the only payment of a block at `height` on the active branch.
    /// Returns the handles it registers. For a mempool: a block built from payments that pass
    /// this, register distinct handles and stay within `RegistryParams::max_per_block` passes
    /// the same rules in `accept_block`.
    pub fn check_attachment(&self, tx: &PaymentTx, statement: &PaymentStatement, height: u64) -> Result<Vec<z0_relation::RegistryHandle>, PaymentReject> {
        let mut stage = registry::RegistryStage::default();
        self.stage_attachment(tx, statement, height, &mut stage)?;
        Ok(stage.handles())
    }

    /// The fees a block of these transactions pays its miner: [`block_fees`] less the
    /// registration burns of the payments' attachments (that part of a fee is destroyed). For
    /// building a template's miner note; the ledger's staging computes the same figure.
    pub fn miner_fees(&self, payments: &[PaymentTx], stake: &[stake::StakeTx]) -> u64 {
        let fees = block_fees(payments, stake);
        if self.registry_params.is_none() && self.fee_floor.is_none() {
            return fees;
        }
        let burn = self.registry_params.map_or(0, |rules| rules.burn);
        let (mut registrations, mut floors) = (0u64, 0u64);
        for tx in payments {
            let Ok(s) = PaymentStatement::from_bytes(&tx.statement) else { continue };
            floors = floors.saturating_add(self.payment_fee_floor(&s));
            let Some(a) = s.attachment.as_deref().filter(|a| !a.is_empty()) else { continue };
            if let Ok(a) = z0_relation::PaymentAttachment::from_bytes(a, self.params.chain_id) {
                registrations += a.registration_handles().len() as u64;
            }
        }
        fees.saturating_sub(registrations.saturating_mul(burn)).saturating_sub(floors)
    }

    /// Every burn on the active branch, oldest first. The amounts add up to the burned total.
    pub fn burns(&self) -> &[BurnRecord] {
        self.registry.burns()
    }

    /// Cumulative atoms burned on the active branch (burn outputs and registration burns).
    pub fn total_burned(&self) -> u64 {
        self.epoch_supply().cumulative_burned().atomic()
    }

    /// Use `verifier` for stake transactions (the default, [`NoStakeVerifier`], refuses them).
    /// Only before the first block is stored: the verifier is part of the validation rules a
    /// replay must reproduce.
    pub fn set_stake_verifier(&mut self, verifier: Box<dyn StakeProofVerifier>) -> Result<(), LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 {
            return Err(LedgerError::StakeVerifierLocked);
        }
        self.stake_verifier = verifier;
        Ok(())
    }

    /// Replace the payment suite registry (AG-1). Only before the first block is stored: the
    /// registry is part of the validation rules a replay must reproduce. `(protocol_version,
    /// suite)` pairs must be unique and windows nonempty.
    pub fn set_payment_suites(&mut self, suites: Vec<PaymentSuite>) -> Result<(), LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 {
            return Err(LedgerError::PaymentSuitesLocked);
        }
        for (i, a) in suites.iter().enumerate() {
            if a.sunset_height.is_some_and(|s| s <= a.activation_height) {
                return Err(LedgerError::InvalidPaymentSuites(format!("suite {}: empty window", a.suite)));
            }
            if aggregate::is_aggregated(a.suite) {
                return Err(LedgerError::InvalidPaymentSuites(format!("suite {}: ids with the aggregated flag are reserved", a.suite)));
            }
            if suites[..i].iter().any(|b| b.suite == a.suite && b.protocol_version == a.protocol_version) {
                return Err(LedgerError::InvalidPaymentSuites(format!("suite {} registered twice", a.suite)));
            }
        }
        self.suites = suites;
        Ok(())
    }

    /// The verifier of `(protocol_version, suite)` at block height `height`, if registered and
    /// active.
    pub fn payment_verifier(&self, protocol_version: u32, suite: u16, height: u64) -> Option<&dyn PaymentProofVerifier> {
        self.suites
            .iter()
            .find(|s| s.suite == suite && s.protocol_version == protocol_version && s.active_at(height))
            .map(|s| s.verifier.as_ref())
    }

    /// Set the aggregation rules. Only before the first block is stored, like the payment
    /// suites; every leaf suite the rules list must be registered, once.
    pub fn set_aggregation(&mut self, rules: Option<aggregate::AggregationRules>) -> Result<(), LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 {
            return Err(LedgerError::AggregationLocked);
        }
        if let Some(r) = &rules {
            for (i, leaf) in r.leaves.iter().enumerate() {
                if r.leaves[..i].iter().any(|l| l.suite == leaf.suite) || !self.suites.iter().any(|s| s.suite == leaf.suite) {
                    return Err(LedgerError::InvalidPaymentSuites(format!("aggregation: leaf suite {} is not a registered suite, or listed twice", leaf.suite)));
                }
            }
            if r.leaves.is_empty() || aggregate::is_aggregated(r.root_suite) {
                return Err(LedgerError::InvalidPaymentSuites("aggregation: no leaf suites, or a flagged root suite".into()));
            }
        }
        self.aggregation = rules;
        Ok(())
    }

    /// The aggregation rules (`set_aggregation`).
    pub fn aggregation_rules(&self) -> Option<&aggregate::AggregationRules> {
        self.aggregation.as_ref()
    }

    /// Registered suites: `(suite, protocol_version, activation, sunset)`.
    pub fn payment_suites(&self) -> Vec<(u16, u32, u64, Option<u64>)> {
        self.suites.iter().map(|s| (s.suite, s.protocol_version, s.activation_height, s.sunset_height)).collect()
    }

    /// Register stake proof suites >= 2 (AG-1). Only before the first block is stored: the
    /// registry is part of the validation rules a replay must reproduce. `(protocol_version,
    /// suite)` pairs must be unique, ids >= 2 and windows nonempty.
    pub fn set_stake_suites(&mut self, suites: Vec<StakeSuite>) -> Result<(), LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 {
            return Err(LedgerError::StakeSuitesLocked);
        }
        for (i, a) in suites.iter().enumerate() {
            if a.suite == DEFAULT_STAKE_PROOF_SUITE || a.suite == 0 {
                return Err(LedgerError::InvalidStakeSuites(format!("suite {}: ids below 2 are reserved (1 = the stake verifier)", a.suite)));
            }
            if a.sunset_height.is_some_and(|s| s <= a.activation_height) {
                return Err(LedgerError::InvalidStakeSuites(format!("suite {}: empty window", a.suite)));
            }
            if suites[..i].iter().any(|b| b.suite == a.suite && b.protocol_version == a.protocol_version) {
                return Err(LedgerError::InvalidStakeSuites(format!("suite {} registered twice", a.suite)));
            }
        }
        self.stake_suites = suites;
        Ok(())
    }

    /// Registered stake suites >= 2: `(suite, protocol_version, activation, sunset)`.
    pub fn stake_suites(&self) -> Vec<(u16, u32, u64, Option<u64>)> {
        self.stake_suites.iter().map(|s| (s.suite, s.protocol_version, s.activation_height, s.sunset_height)).collect()
    }

    /// Whether stake suite `suite` is accepted in a block at `height` (suite 1: always).
    pub fn stake_suite_active(&self, suite: u16, height: u64) -> bool {
        self.stake_verifier_for(suite, height).is_ok()
    }

    /// Whether stake transactions can be accepted at all: a suite-1 verifier other than
    /// `NoStakeVerifier`, or any stake suite >= 2.
    pub fn stake_enabled(&self) -> bool {
        self.stake_verifier.enabled() || !self.stake_suites.is_empty()
    }

    pub fn params(&self) -> &ChainParams {
        &self.params
    }

    pub fn tip_height(&self) -> u64 {
        self.base + self.chain.len() as u64 - 1
    }

    pub fn tip_id(&self) -> BlockId {
        self.tip_entry().id
    }

    pub fn genesis_id(&self) -> BlockId {
        self.genesis
    }

    /// The genesis body: empty on the dev rule, the premine note under emission v2.
    pub fn genesis_body(&self) -> &BlockBody {
        &self.blocks.get(&self.genesis).and_then(|b| b.held.as_deref()).expect("genesis is always held").body
    }

    /// The emission profile of this chain (`z0_core::EmissionParams::dev()` unless
    /// [`Self::set_genesis_emission`] chose another).
    pub fn emission(&self) -> &'static EmissionParams {
        self.tip_entry().supply.params()
    }

    /// Emission v2 from genesis (`z0_core::EmissionParams::is_v2`): the supply follows
    /// `emission` (premine, founders' reward, its epoch length), and the genesis block carries
    /// the premine notes `outputs` / `openings`, which the reward policy checks at height 0
    /// against the genesis budget (`issuance::EmissionIssuance`). The notes enter the note and
    /// origin trees at height 0 as **ordinary** origins: the premine is unlocked,
    /// spendable and bondable at once with no reward maturity. The genesis
    /// id changes because it binds the notes; the new id is returned.
    ///
    /// Only on a fresh ledger. A ledger that never calls this keeps the exact dev genesis.
    pub fn set_genesis_emission(
        &mut self,
        emission: &'static EmissionParams,
        outputs: Vec<Digest64>,
        openings: Vec<Vec<u8>>,
    ) -> Result<BlockId, LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 || self.chain[0].note_count != 0 {
            return Err(LedgerError::Rewards("the genesis emission is set once, on a fresh ledger".into()));
        }
        if outputs.len() > MAX_BLOCK_REWARD_OUTPUTS || openings.iter().any(|o| o.len() > issuance::MAX_REWARD_OPENING_BYTES) {
            return Err(LedgerError::BlockLimits);
        }
        // Finality rules set earlier must fit this profile's staking epoch.
        if let Some(f) = &self.finality_params {
            f.validate_for(emission.staking_epoch_blocks).map_err(LedgerError::InvalidFinality)?;
        }
        let old = self.chain[0].id;
        let header_commitment = self.genesis_body().header_commitment;
        let mut supply = EpochSupplyState::genesis_for(emission);
        let issue = supply.issue_block(0, Amount::ZERO).map_err(|e| LedgerError::Rewards(format!("genesis supply: {e:?}")))?;
        let full = self.expand_reward_openings(&openings)?;
        self.check_reward_note_versions(&full)?;
        let issued = self
            .rewards
            .check_budget(0, 0, &issue.budget(), &header_commitment, &outputs, &full)
            .map_err(LedgerError::Rewards)?;
        if issued != issue.actual_issued().atomic() {
            return Err(LedgerError::Rewards(format!("genesis must issue {} atoms, the policy reports {issued}", issue.actual_issued().atomic())));
        }
        let mut fresh: HashSet<Digest64> = HashSet::with_capacity(outputs.len());
        for c in &outputs {
            if !fresh.insert(*c) {
                return Err(LedgerError::DuplicateCommitment(*c));
            }
        }
        let mut notes = self.notes.clone();
        let mut origins = self.origins.clone();
        notes.append_batch(&outputs).map_err(|_| LedgerError::Capacity)?;
        let records: Vec<OriginRecord> = outputs
            .iter()
            .map(|c| {
                OriginRecord::new(
                    self.params.chain_id,
                    *c,
                    self.note_version,
                    self.params.protocol_version,
                    self.params.validation_tag,
                    0,
                    // Unlocked premine: no reward maturity.
                    OriginKindClaim::Ordinary,
                )
            })
            .collect();
        origins.append_batch(&records).map_err(|_| LedgerError::Capacity)?;
        let body = BlockBody { header_commitment, reward_outputs: outputs, payments: vec![], reward_openings: openings, aggregate: None };
        let id = block_id(&NO_PARENT, 0, &body);
        let entry = &mut self.chain[0];
        entry.id = id;
        entry.note_root = notes.snapshot().root();
        entry.note_count = notes.snapshot().leaf_count();
        entry.origin_root = origins.snapshot().root();
        entry.origin_count = origins.snapshot().leaf_count();
        entry.supply = supply;
        self.blocks.remove(&old);
        let digest = BodyDigest::of(&body, &[]);
        self.blocks.insert(id, StoredBlock::new(NO_PARENT, 0, body, vec![], digest));
        self.genesis = id;
        self.notes = notes;
        self.origins = origins;
        self.commitments.extend(fresh);
        self.reset_history();
        Ok(id)
    }

    /// Another emission profile for a fresh ledger with no premine: the dev genesis with that
    /// profile's epoch length and claim windows (a dev network rehearsing a rule of main). A
    /// profile with a premine or founders' reward goes through [`Self::set_genesis_emission`].
    pub fn set_emission(&mut self, emission: &'static EmissionParams) -> Result<(), LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 || self.chain[0].note_count != 0 {
            return Err(LedgerError::Rewards("the emission is set once, on a fresh ledger".into()));
        }
        if emission.is_v2() {
            return Err(LedgerError::Rewards("a premine needs the genesis emission".into()));
        }
        if let Some(f) = &self.finality_params {
            f.validate_for(emission.staking_epoch_blocks).map_err(LedgerError::InvalidFinality)?;
        }
        let mut supply = EpochSupplyState::genesis_for(emission);
        supply.issue_block(0, Amount::ZERO).map_err(|e| LedgerError::Rewards(format!("genesis supply: {e:?}")))?;
        self.chain[0].supply = supply;
        self.reset_history();
        Ok(())
    }

    pub fn finalized_height(&self) -> u64 {
        self.finalized
    }

    /// Lowest height a reorganization on this node can fork at: the finalized height, or
    /// higher after `prune_reorg_data`.
    pub fn reorg_base(&self) -> u64 {
        self.reorg_base
    }

    /// Whether the body of block `id` is held (every active block, and side blocks until
    /// `prune_side_blocks` or `finalize` drops them).
    pub fn has_block(&self, id: &BlockId) -> bool {
        self.blocks.contains_key(id)
    }

    pub fn block_at(&self, height: u64) -> Option<BlockId> {
        self.entry(height).map(|e| e.id)
    }

    /// Whether `nullifier` is spent on the active branch (also when the archive cannot be read).
    pub fn is_spent(&self, nullifier: &Digest64) -> bool {
        self.spent(nullifier).unwrap_or(true)
    }

    /// Note-tree root after the active block at `height` (a candidate anchor).
    pub fn note_root_at(&self, height: u64) -> Option<Digest64> {
        self.entry(height).map(|e| e.note_root)
    }

    /// Note-tree leaves after the active block at `height`.
    pub fn note_count_at(&self, height: u64) -> Option<u64> {
        self.entry(height).map(|e| e.note_count)
    }

    pub fn note_count(&self) -> u64 {
        self.notes.snapshot().leaf_count()
    }

    /// Whether `commitment` is already a note-tree leaf on the active branch. A block creating it
    /// again is refused (`LedgerError::DuplicateCommitment`); mempools and template builders can
    /// use this to drop such transactions early.
    pub fn has_commitment(&self, commitment: &Digest64) -> bool {
        self.committed(commitment).unwrap_or(true)
    }

    /// Origin snapshot (count, root) after the active block at `height`.
    pub fn origin_snapshot_at(&self, height: u64) -> Option<(u64, Digest64)> {
        self.entry(height).map(|e| (e.origin_count, e.origin_root))
    }

    /// Anchor eligibility for a payment whose parent is `parent_height` on the active branch
    /// and whose reference height is the parent itself.
    pub fn is_eligible_anchor(&self, anchor: &Digest64, parent_height: u64) -> bool {
        self.is_eligible_anchor_at(anchor, parent_height, parent_height)
    }

    /// Anchor eligibility for a payment with reference height `reference_height` included on top
    /// of `parent_height`: the note root at some h' <= min(reference height,
    /// `branch_final_height(parent_height)`), within `anchor_window` of the parent.
    ///
    /// Consensus rule: the bound is a function of the block's own ancestry, never of the node's
    /// `finalized_height`, which depends on the branches a node happened to see.
    pub fn is_eligible_anchor_at(&self, anchor: &Digest64, parent_height: u64, reference_height: u64) -> bool {
        if parent_height > self.tip_height() || reference_height > parent_height {
            return false;
        }
        let low = parent_height.saturating_sub(self.params.anchor_window);
        let high = self.branch_final_height(parent_height).min(reference_height);
        low <= high && (low..=high).any(|h| self.entry(h).is_some_and(|e| e.note_root == *anchor))
    }

    /// Final height of the active branch as seen by a block on top of `parent_height`:
    /// `max(parent_height - finality_depth, checkpoint-final height)`, both taken from the
    /// branch itself. Without a depth rule the first term is 0. Every node that holds the same
    /// ancestry computes the same value, whatever it finalized locally.
    ///
    /// Exact for `parent_height == tip_height()` (every block validation). For a lower parent
    /// the checkpoint term is the tip branch's, clipped to the parent.
    pub fn branch_final_height(&self, parent_height: u64) -> u64 {
        let by_depth = self.finality_depth.map_or(0, |d| parent_height.saturating_sub(d));
        let by_votes = self.checkpoint_final_height().unwrap_or(0).min(parent_height);
        by_depth.max(by_votes)
    }

    /// Consensus depth rule for anchor finality (network.json `finality_depth`). Only before the
    /// first block: it decides which blocks are valid, so a replay must use the same value.
    pub fn set_finality_depth(&mut self, depth: Option<u64>) -> Result<(), LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 {
            return Err(LedgerError::RulesLocked);
        }
        self.finality_depth = depth;
        Ok(())
    }

    pub fn finality_depth(&self) -> Option<u64> {
        self.finality_depth
    }

    /// Whether `reference_height` is usable by a payment included on top of `parent_height`.
    pub fn reference_in_window(&self, parent_height: u64, reference_height: u64) -> bool {
        reference_height <= parent_height && parent_height - reference_height <= self.params.payment_window
    }

    /// The context a payment with reference height `reference_height` is proven against: origin
    /// snapshot recorded at that height on the active branch. `None` above the tip.
    pub fn context_at(&self, anchor: Digest64, reference_height: u64) -> Option<TransportContext> {
        let entry = self.entry(reference_height)?;
        Some(TransportContext {
            chain_id: self.params.chain_id,
            protocol_version: self.params.protocol_version,
            validation_tag: self.params.validation_tag,
            anchor,
            origin_count: entry.origin_count,
            origin_root: entry.origin_root,
            parent_height: reference_height,
        })
    }

    /// The context for a payment proven now (reference height = current tip).
    pub fn expected_context(&self, anchor: Digest64) -> TransportContext {
        self.context_at(anchor, self.tip_height()).expect("tip exists")
    }

    pub fn total_fees(&self) -> u128 {
        self.tip_entry().fees
    }

    /// Cumulative native issuance (atoms) on the active branch through the tip.
    pub fn total_issued(&self) -> u64 {
        self.tip_entry().issued()
    }

    /// Cumulative native issuance (atoms) through the active block at `height`.
    pub fn issued_at(&self, height: u64) -> Option<u64> {
        self.entry(height).map(|e| e.issued())
    }

    /// Epoch-model supply state after the active block at `height`.
    pub fn epoch_supply_at(&self, height: u64) -> Option<EpochSupplyState> {
        self.entry(height).map(|e| e.supply)
    }

    /// Epoch-model supply state at the tip.
    pub fn epoch_supply(&self) -> EpochSupplyState {
        self.tip_entry().supply
    }

    /// The budget of the next block (height tip + 1) under the epoch model: what a template
    /// pays (`SplitIssuance::rewards_for_budget`).
    pub fn next_block_budget(&self) -> Result<BlockBudget, String> {
        let height = self.tip_height() + 1;
        self.epoch_supply().block_budget(height).map_err(|e| format!("{e:?}"))
    }

    /// Test-only: pretend genesis already issued `issued` atoms, to exercise the cap without
    /// mining ~84M blocks. Only valid on a fresh ledger.
    #[cfg(test)]
    pub(crate) fn set_genesis_issued_for_test(&mut self, issued: u64) {
        assert_eq!(self.chain.len(), 1, "fresh ledger only");
        self.chain[0].supply = EpochSupplyState::new(Amount::from_atomic(issued), Amount::ZERO, 0, &[]).expect("issued <= cap");
    }

    /// Digest of the complete active state; equal digests mean equal state on any node.
    /// Version 4 until the finality rules apply to the tip, then version 5: the v4 digest bound
    /// with the finality rules and state (`finality`). A ledger without finality, or below the
    /// activation height, has exactly the digest it had before finality existed.
    pub fn state_digest(&self) -> Digest64 {
        let v4 = self.state_digest_v4();
        let v5 = match self.finality_digest() {
            None => v4,
            Some(f) => hash(b"z0.ledger.state.v5", &[&v4, &f]),
        };
        // Version 6 on a chain with note version 3 or a registry: the digest so far bound with
        // those rules, the registry tree and the burned total. Any other ledger keeps exactly
        // the digest it had before these existed.
        let v6 = if self.note_version == RECIPIENT_NOTE_VERSION && self.registry_params.is_none() {
            v5
        } else {
            self.state_digest_v6(&v5)
        };
        // Version 7 on a chain with a governance key set: bound with the registry updates.
        match &self.governance {
            None => v6,
            Some((params, _)) => hash(b"z0.ledger.state.v7", &[&v6, &self.gov.digest(params)]),
        }
    }

    fn state_digest_v6(&self, v5: &Digest64) -> Digest64 {
        // Stake statement v3 (open-ended bonds, note version 3): the unbond requests (their
        // running digest binds the ended set of every epoch) and the exited tags.
        let mut ended = Vec::new();
        if self.stake_params().open_bonds() {
            let mut exited: Vec<&Digest64> = self.stake.exited.iter().collect();
            exited.sort_unstable();
            let exited: Vec<u8> = exited.into_iter().flatten().copied().collect();
            ended.extend_from_slice(&(self.stake.unbonds.len() as u64).to_be_bytes());
            ended.extend_from_slice(&self.stake.unbond_digest());
            ended.extend_from_slice(&hash(b"z0.ledger.exited-tags.v1", &[&exited]));
        }
        let (note_version, registry, root, len, burned) = (
            self.note_version.to_be_bytes(),
            self.registry_params.map(|p| p.encode()).unwrap_or_default(),
            self.registry.root(),
            self.registry.len().to_be_bytes(),
            self.total_burned().to_be_bytes(),
        );
        let mut fields: Vec<&[u8]> = vec![v5, &note_version, &registry, &root, &len, &burned];
        // only with open-ended bonds: every other v6 ledger keeps its digest
        if !ended.is_empty() {
            fields.push(&ended);
        }
        // only with a fee floor, under its own tag
        let floor = self.fee_floor.map(|f| f.encode()).unwrap_or_default();
        if !floor.is_empty() {
            fields.push(&floor);
        }
        // only with reward accounts, under their own tag
        let accounts = self.account_params.map(|p| [p.encode(), self.accounts.digest().to_vec()].concat()).unwrap_or_default();
        if !accounts.is_empty() {
            fields.push(&accounts);
        }
        hash(b"z0.ledger.state.v6", &fields)
    }

    fn state_digest_v4(&self) -> Digest64 {
        let tip = self.tip_entry();
        let mut open = Vec::new();
        for e in tip.supply.open_epochs() {
            open.extend_from_slice(&e.epoch().to_be_bytes());
            open.extend_from_slice(&e.budget().atomic().to_be_bytes());
            open.extend_from_slice(&e.claimed().atomic().to_be_bytes());
        }
        hash(
            b"z0.ledger.state.v4",
            &[
                &self.params.chain_id,
                &self.params.protocol_version.to_be_bytes(),
                &self.params.validation_tag,
                &self.params.anchor_window.to_be_bytes(),
                &self.params.payment_window.to_be_bytes(),
                &self.tip_height().to_be_bytes(),
                &tip.id,
                &tip.note_root,
                &tip.note_count.to_be_bytes(),
                &tip.origin_root,
                &tip.origin_count.to_be_bytes(),
                &tip.nullifier_acc,
                &self.nullifier_count().to_be_bytes(),
                &tip.fees.to_be_bytes(),
                &tip.issued().to_be_bytes(),
                &self.finalized.to_be_bytes(),
                // v4: staking (epoch counters, registry, vote nullifiers, slashes).
                &tip.supply.current_epoch().to_be_bytes(),
                &open,
                &tip.stake_acc,
                &(self.stake.bonds.len() as u64).to_be_bytes(),
                &(self.stake.votes.len() as u64).to_be_bytes(),
                &(self.stake.slashes.len() as u64).to_be_bytes(),
            ],
        )
    }

    /// Store a block. If it extends the tip it is validated and connected immediately.
    pub fn accept_block(&mut self, parent: BlockId, body: BlockBody) -> Result<(BlockId, Accepted), LedgerError> {
        self.accept_block_full(parent, body, vec![])
    }

    /// As `accept_block`, with a stake section (`stake`, block order).
    pub fn accept_block_full(&mut self, parent: BlockId, body: BlockBody, stake: Vec<StakeTx>) -> Result<(BlockId, Accepted), LedgerError> {
        let digest = BodyDigest::of(&body, &stake);
        self.accept_block_digested(parent, body, stake, digest)
    }

    /// As `accept_block_full`, with the body's digest form computed by the caller: the block id
    /// and the proof checks use its statement and proof digests, so no proof is hashed here.
    /// `digest` must be `BodyDigest::of(&body, &stake)`, except that a proof may be left out
    /// (empty) of a block whose proofs need no verification: `digest` then has its digest.
    pub fn accept_block_digested(&mut self, parent: BlockId, body: BlockBody, stake: Vec<StakeTx>, digest: BodyDigest) -> Result<(BlockId, Accepted), LedgerError> {
        debug_assert!(digest.covers(&body, &stake), "a body digest of other bytes");
        self.check_stranded()?;
        if !stake::within_block_limits(&stake) {
            return Err(LedgerError::BlockLimits);
        }
        if body.payments.len() > MAX_BLOCK_PAYMENTS
            || body.reward_outputs.len() > MAX_BLOCK_REWARD_COMMITMENTS
            || body.reward_openings.len() > MAX_BLOCK_REWARD_OPENINGS
            || body.reward_openings.iter().any(|o| o.len() > issuance::MAX_REWARD_OPENING_BYTES)
        {
            return Err(LedgerError::BlockLimits);
        }
        if self.limits.max_block_bytes.is_some() && !self.limits.block_fits(encode_block_body(&body, &stake).len()) {
            return Err(LedgerError::BlockLimits);
        }
        if self.invalid.contains(&parent) {
            return Err(LedgerError::KnownInvalid);
        }
        let parent_height = self.blocks.get(&parent).ok_or(LedgerError::UnknownParent)?.height;
        let height = parent_height.checked_add(1).ok_or(LedgerError::HeightExhausted)?;
        if height <= self.finalized {
            return Err(LedgerError::AtOrBelowFinalized);
        }
        let id = block_id_of_digest(&parent, height, &digest);
        if self.invalid.contains(&id) {
            return Err(LedgerError::KnownInvalid);
        }
        if self.blocks.contains_key(&id) {
            return Err(LedgerError::DuplicateBlock);
        }
        self.blocks.insert(id, StoredBlock::new(parent, height, body, stake, digest));
        self.side.insert((height, id));
        if parent != self.tip_id() {
            if self.bodies.is_some() {
                self.loose.push(id);
            }
            return Ok((id, Accepted::StoredSideBranch));
        }
        if let Err(error) = self.connect(id) {
            self.blocks.remove(&id);
            if error.is_block_fault() {
                self.invalid.insert(id);
            }
            return Err(error);
        }
        Ok((id, Accepted::Connected))
    }

    /// Operator tool: forget that block `id` was refused, so it is validated again
    /// when it is offered next. Returns whether it was marked. Validity rules are deterministic,
    /// so this matters only after a bug or a rule change; it never makes an invalid block valid.
    pub fn reconsider_block(&mut self, id: &BlockId) -> bool {
        self.invalid.remove(id)
    }

    /// As [`Self::reconsider_block`] for every marked block. Returns how many were marked.
    pub fn reconsider_all(&mut self) -> usize {
        let n = self.invalid.len();
        self.invalid.clear();
        n
    }

    /// Block ids this ledger refuses without validating them again.
    pub fn invalid_blocks(&self) -> Vec<BlockId> {
        self.invalid.iter().copied().collect()
    }

    /// Make `target` (a known block) the tip. Fails without any state change if the fork point
    /// is below the finalized height or any block on the new branch is invalid.
    pub fn reorganize_to(&mut self, target: BlockId) -> Result<(), LedgerError> {
        self.check_stranded()?;
        if self.invalid.contains(&target) {
            return Err(LedgerError::KnownInvalid);
        }
        let mut path = Vec::new();
        let mut cursor = target;
        let fork = loop {
            let block = self.blocks.get(&cursor).ok_or(LedgerError::UnknownBlock)?;
            if self.block_at(block.height) == Some(cursor) {
                break block.height;
            }
            if self.invalid.contains(&cursor) {
                return Err(LedgerError::KnownInvalid);
            }
            path.push(cursor);
            cursor = block.parent;
        };
        if fork < self.finalized {
            return Err(LedgerError::AtOrBelowFinalized);
        }
        if fork < self.reorg_base {
            return Err(LedgerError::BelowReorgHorizon);
        }
        let old: Vec<BlockId> = self.chain.range((fork - self.base) as usize + 1..).map(|e| e.id).collect();
        // The old branch must be connectable again if the new one fails. Whichever branch ends
        // up off the chain keeps its bodies only until they are old enough to drop.
        if self.bodies.is_some() {
            self.loose.extend(old.iter().chain(path.iter()));
        }
        for id in &old {
            self.restore_body(id)?;
        }
        while self.tip_height() > fork {
            self.disconnect_tip()?;
        }
        for id in path.iter().rev() {
            if let Err(error) = self.connect(*id) {
                if error.is_block_fault() {
                    self.invalid.insert(*id);
                }
                while self.tip_height() > fork {
                    self.disconnect_tip()?;
                }
                for previous in &old {
                    self.connect(*previous).map_err(|_| LedgerError::Internal("previous branch failed to reconnect"))?;
                }
                return Err(error);
            }
        }
        Ok(())
    }

    /// Mark the active block at `height` final. Undo data and competing blocks at or below it are
    /// dropped; nothing at or below it can be disconnected afterwards.
    pub fn finalize(&mut self, height: u64) -> Result<(), LedgerError> {
        self.check_stranded()?;
        if height < self.finalized || height > self.tip_height() {
            return Err(LedgerError::FinalizeOutOfRange);
        }
        self.finalized = height;
        self.drop_undo_below(height);
        self.prune_side_blocks(height);
        self.prune_finality(height);
        Ok(())
    }

    fn drop_undo_below(&mut self, height: u64) {
        if height > self.reorg_base {
            let n = (height - self.reorg_base) as usize;
            // The new oldest record must hold its frontiers.
            if self.undo.get(n).is_some_and(|u| u.frontiers.is_none()) {
                match self.frontiers_before(n) {
                    Ok(f) => self.undo[n].frontiers = Some(Box::new(f)),
                    Err(_) => return,
                }
            }
            let first = self.reorg_base + 1;
            let gone: Vec<Undo> = self.undo.drain(..n).collect();
            self.archive_undo(&gone, first);
            self.reorg_base = height;
            self.archive_heights();
        }
    }

    /// The note and origin frontiers before the block of undo record `index`.
    fn frontiers_before(&self, index: usize) -> Result<(CommitmentFrontier, OriginFrontier), LedgerError> {
        let from = (0..=index).rev().find(|&i| self.undo.get(i).is_some_and(|u| u.frontiers.is_some())).ok_or(LedgerError::Internal("no undo frontiers"))?;
        let (mut notes, mut origins) = self.undo[from].frontiers.as_deref().cloned().ok_or(LedgerError::Internal("no undo frontiers"))?;
        for i in from..index {
            let height = self.reorg_base + 1 + i as u64;
            self.append_leaves(&mut notes, &mut origins, height, &self.undo[i].created)?;
        }
        Ok((notes, origins))
    }

    /// Append the leaves a block at `height` created to both frontiers.
    fn append_leaves(&self, notes: &mut CommitmentFrontier, origins: &mut OriginFrontier, height: u64, created: &[NewLeaf]) -> Result<(), LedgerError> {
        for chunk in created.chunks(MAX_FRONTIER_BATCH) {
            let commitments: Vec<Digest64> = chunk.iter().map(|(c, _, _)| *c).collect();
            notes.append_batch(&commitments).map_err(|_| LedgerError::Capacity)?;
            let records: Vec<OriginRecord> = chunk
                .iter()
                .map(|(c, version, kind)| OriginRecord::new(self.params.chain_id, *c, self.note_version, *version, self.params.validation_tag, height, *kind))
                .collect();
            origins.append_batch(&records).map_err(|_| LedgerError::Capacity)?;
        }
        Ok(())
    }

    /// Drop the undo data of active blocks at or below `height` (clipped to the tip). The
    /// chain can then no longer be disconnected below it on this node
    /// (`LedgerError::BelowReorgHorizon`). This bounds memory; it finalizes nothing.
    pub fn prune_reorg_data(&mut self, height: u64) {
        self.drop_undo_below(height.min(self.tip_height()));
    }

    /// Drop the bodies of side-branch blocks at or below `height`. A branch through them can be
    /// connected again only after its blocks are offered again.
    pub fn prune_side_blocks(&mut self, height: u64) {
        let above = self.side.split_off(&(height.saturating_add(1), [0; 64]));
        for (h, id) in std::mem::replace(&mut self.side, above) {
            if self.block_at(h) != Some(id) {
                self.blocks.remove(&id);
            }
        }
        self.prune_side_states();
    }

    /// Approximate heap use of the larger parts, for operators.
    pub fn memory(&self) -> LedgerMemory {
        let set = |n: usize| n * (size_of::<Digest64>() + 1);
        let mut m = LedgerMemory { blocks: self.blocks.len(), ..LedgerMemory::default() };
        m.block_map = self.blocks.capacity() * (size_of::<BlockId>() + size_of::<StoredBlock>() + 1);
        for b in self.blocks.values() {
            if b.held.is_some() {
                m.bodies_held += 1;
            }
            m.bodies += b.heap_bytes();
        }
        m.chain = self.chain.capacity() * size_of::<HeightEntry>();
        m.undo_records = self.undo.len();
        m.undo = self.undo.iter().map(Undo::heap_bytes).sum();
        m.nullifiers = set(self.nullifiers.capacity());
        m.commitments = set(self.commitments.capacity());
        m.facts = set(self.proof_facts.len());
        m.archive_cache = self.archive_cache_bytes();
        m
    }

    fn disconnect_tip(&mut self) -> Result<(), LedgerError> {
        if self.tip_height() <= self.finalized {
            return Err(LedgerError::AtOrBelowFinalized);
        }
        if self.tip_height() <= self.reorg_base {
            return Err(LedgerError::BelowReorgHorizon);
        }
        let last = self.undo.len().checked_sub(1).ok_or(LedgerError::Internal("missing undo record"))?;
        let (notes, origins) = match &self.undo[last].frontiers {
            Some(f) => (**f).clone(),
            None => self.frontiers_before(last)?,
        };
        let leaving = self.state_leaving()?;
        let undo = self.undo.pop_back().ok_or(LedgerError::Internal("missing undo record"))?;
        self.notes = notes;
        self.origins = origins;
        for n in &undo.nullifiers {
            self.nullifiers.remove(n);
        }
        for (c, _, _) in &undo.created {
            self.commitments.remove(c);
        }
        self.stake.revert(undo.stake);
        self.fin.revert(undo.finality);
        self.registry.revert(undo.registry);
        self.gov.revert(undo.governance);
        self.accounts.revert(self.tip_height(), undo.accounts);
        if let Some(e) = self.chain.pop_back() {
            let height = self.base + self.chain.len() as u64;
            self.epoch_log.remove(&height);
            self.side.insert((height, e.id));
        }
        self.state_left(leaving);
        Ok(())
    }

    /// Validate block `id` against the current tip (its parent) and apply it atomically.
    fn connect(&mut self, id: BlockId) -> Result<(), LedgerError> {
        if !self.blocks.contains_key(&id) {
            return Err(LedgerError::UnknownBlock);
        }
        self.restore_body(&id)?;
        let block = self.blocks.remove(&id).ok_or(LedgerError::UnknownBlock)?;
        if let Some(trace) = self.epoch_trace.get_mut().unwrap_or_else(|e| e.into_inner()).as_mut() {
            trace.clear();
        }
        let result = self.connect_body(id, &block);
        let height = block.height;
        self.blocks.insert(id, block);
        if result.is_ok() {
            if let Some(trace) = self.epoch_trace.get_mut().unwrap_or_else(|e| e.into_inner()).as_mut() {
                self.epoch_log.insert(height, epoch::EpochBlock { height, id, entries: std::mem::take(trace) });
            }
            if let Some((_, keep)) = self.bodies {
                self.drop_bodies_below(self.tip_height().saturating_sub(keep));
            }
        }
        result
    }

    fn connect_body(&mut self, id: BlockId, block: &StoredBlock) -> Result<(), LedgerError> {
        if block.parent != self.tip_id() || block.height != self.tip_height() + 1 {
            return Err(LedgerError::Internal("connect requires the parent to be the tip"));
        }
        let held = block.held.as_deref().ok_or(LedgerError::Internal("connect without the block body"))?;
        let body = &held.body;
        let height = block.height;
        let parent_height = self.tip_height();
        let issued_before = self.total_issued();
        // Epoch model (staking P3/P4): roll into the block's epoch (expiring closed claim windows),
        // clip the subsidy to the capacity left after the open staking budgets, add this block's
        // staking share to B_e. The coinbase never pays staking.
        let mut rolled = self.epoch_supply();
        let epoch_issue = rolled.issue_block(height, Amount::ZERO).map_err(|e| LedgerError::Rewards(format!("epoch supply: {e:?}")))?;
        // The registry here is the parent's: a miner is named by a handle registered before
        // this block.
        let (note_openings, credits, claims) = self.split_reward_openings(&body.reward_openings)?;
        let reward_notes = body
            .reward_outputs
            .len()
            .checked_sub(claims.len())
            .ok_or_else(|| LedgerError::Rewards("every claim has a reward output".into()))?;
        let (note_outputs, claim_outputs) = body.reward_outputs.split_at(reward_notes);
        if note_openings.len() > MAX_BLOCK_REWARD_OUTPUTS || note_outputs.len() > MAX_BLOCK_REWARD_OUTPUTS {
            return Err(LedgerError::BlockLimits);
        }
        let reward_openings = self.expand_note_openings(&note_openings)?;
        self.check_reward_note_versions(&reward_openings)?;
        let block_issued = self
            .rewards
            .check_budget_with_credits(height, issued_before, &epoch_issue.budget(), &body.header_commitment, note_outputs, &reward_openings, &credits)
            .map_err(LedgerError::Rewards)?;
        // Credits and claims name handles registered before this block. A claim's note goes to
        // the registered capability with exactly the mature amount; it issues nothing.
        let mut credit_total = 0u64;
        for (handle, atoms) in &credits {
            if self.registry.get(handle).is_none() {
                return Err(LedgerError::Rewards("a reward credit names a handle that is not registered".into()));
            }
            credit_total = credit_total.checked_add(*atoms).ok_or(LedgerError::Capacity)?;
        }
        for ((handle, amount, serial, blinding), output) in claims.iter().zip(claim_outputs) {
            let entry = self.registry.get(handle).ok_or_else(|| LedgerError::Rewards("a reward claim names a handle that is not registered".into()))?;
            let note = issuance::RewardOpening { role: issuance::RewardRole::Miner, capability: entry.capability.clone(), amount: *amount, serial: *serial, blinding: *blinding };
            if note.commitment(self.params.chain_id, self.params.protocol_version).map_err(LedgerError::Rewards)? != *output {
                return Err(LedgerError::Rewards("a reward claim's output is not the note of its opening".into()));
            }
        }
        let account_stage = match &self.account_params {
            Some(params) => {
                let claimed: Vec<_> = claims.iter().map(|(handle, amount, _, _)| (*handle, *amount)).collect();
                self.accounts.stage(params, height, &credits, &claimed).map_err(|e| LedgerError::Rewards(format!("reward accounts: {e:?}")))?
            }
            None => accounts::AccountStage::default(),
        };
        // The ledger enforces the cap itself, whatever the policy reports: issued + reserved
        // staking budgets <= ISSUANCE_CAP (EpochSupplyState::new refuses otherwise).
        let open: Vec<_> = rolled.open_epochs().collect();
        let supply = issued_before
            .checked_add(block_issued)
            .filter(|total| *total <= z0_core::ISSUANCE_CAP_ATOMIC)
            .and_then(|total| EpochSupplyState::new_for(rolled.params(), Amount::from_atomic(total), rolled.cumulative_burned(), rolled.current_epoch(), &open).ok())
            .ok_or_else(|| LedgerError::Rewards("block issuance exceeds the issuance cap".into()))?;

        // Stage everything against the parent state; nothing is published until all checks pass.
        let mut staged_nullifiers: Vec<Digest64> = Vec::new();
        let mut seen: HashSet<Digest64> = HashSet::new();
        let mut outputs: Vec<(Digest64, u32)> = Vec::new();
        let mut fees: u128 = 0;
        let mut registrations = registry::RegistryStage::default();
        // The section rules first: they cost no proof verification.
        let (mut flagged, mut plain) = (Vec::new(), Vec::new());
        for (index, tx) in body.payments.iter().enumerate() {
            let statement = held.digest.payments[index].statement;
            if !aggregate::is_aggregated(tx.proof_suite) {
                plain.push(statement);
                continue;
            }
            let reject = |reason| LedgerError::Payment { index, reason };
            let leaf = aggregate::leaf_suite(tx.proof_suite).ok_or_else(|| reject(PaymentReject::Aggregated(aggregate::AggregateReject::ReservedLeafSuite)))?;
            if !tx.proof.is_empty() {
                return Err(reject(PaymentReject::Aggregated(aggregate::AggregateReject::ProofPresent)));
            }
            self.payment_verifier(self.params.protocol_version, leaf, height).ok_or_else(|| reject(PaymentReject::UnknownProofSuite))?;
            flagged.push((leaf, statement));
        }
        let needs_root = aggregate::check_section(self.aggregation.as_ref(), height, body.aggregate.as_ref(), &flagged, &plain).map_err(LedgerError::Aggregate)?;
        let mut aggregated = Vec::new();
        for (index, tx) in body.payments.iter().enumerate() {
            let reject = |reason| LedgerError::Payment { index, reason };
            if tx.statement.len() > MAX_STATEMENT_BYTES {
                return Err(reject(PaymentReject::StatementTooLarge));
            }
            if tx.proof.len() > self.limits.payment_proof_limit(tx.proof_suite) {
                return Err(reject(PaymentReject::ProofTooLarge));
            }
            let statement = PaymentStatement::from_bytes(&tx.statement).map_err(|_| reject(PaymentReject::StatementDecode))?;
            let canonical = statement.canonical_bytes().map_err(|_| reject(PaymentReject::StatementDecode))?;
            if canonical != tx.statement {
                return Err(reject(PaymentReject::NotCanonical));
            }
            if statement.chain_id != self.params.chain_id
                || statement.protocol_version != self.params.protocol_version
                || statement.validation_tag != self.params.validation_tag
            {
                return Err(reject(PaymentReject::WrongChain));
            }
            self.stage_attachment(tx, &statement, height, &mut registrations).map_err(reject)?;
            for n in &statement.input_nullifiers {
                if self.spent(n)? {
                    return Err(reject(PaymentReject::NullifierSpent));
                }
                if !seen.insert(*n) {
                    return Err(reject(PaymentReject::NullifierRepeated));
                }
            }
            if !self.reference_in_window(parent_height, tx.reference_height) {
                return Err(reject(PaymentReject::ReferenceOutOfWindow));
            }
            if !self.is_eligible_anchor_at(&statement.anchor, parent_height, tx.reference_height) {
                return Err(reject(PaymentReject::AnchorNotEligible));
            }
            let context = self
                .context_at(statement.anchor, tx.reference_height)
                .ok_or(LedgerError::Internal("reference height above parent"))?;
            let digests = &held.digest.payments[index];
            if let Some(leaf) = aggregate::leaf_suite(tx.proof_suite) {
                // Attested by the block's root proof below.
                let leaf_key = *self.aggregation.as_ref().and_then(|r| r.leaf_key(leaf)).ok_or(LedgerError::Internal("leaf suite checked without rules"))?;
                aggregated.push(aggregate::Entry { leaf_suite: leaf, leaf_key, statement: digests.statement, context });
            } else {
                self.trace_epoch_entry(|| epoch::EpochEntry { kind: epoch::PAYMENT, suite: tx.proof_suite, statement: digests.statement, context: encode_context(&context) });
                let fact = proof_fact_suite(&digests.statement, &digests.proof, &context, tx.proof_suite);
                let known = self.proof_facts.contains(&fact);
                let verifier = self
                    .payment_verifier(statement.protocol_version, tx.proof_suite, height)
                    .ok_or_else(|| reject(PaymentReject::UnknownProofSuite))?;
                if !known {
                    verifier
                        .verify_hashed(&tx.statement, &tx.proof, (&digests.statement, &digests.proof), &context)
                        .map_err(|e| reject(PaymentReject::Proof(e)))?;
                    self.proof_facts.insert(fact);
                }
            }
            fees += u128::from(statement.native_fee.atomic());
            staged_nullifiers.extend_from_slice(&statement.input_nullifiers);
            outputs.extend(statement.outputs.iter().map(|o| (o.commitment, statement.protocol_version)));
        }
        if needs_root {
            let (section, rules) = (body.aggregate.as_ref().zip(held.digest.aggregate.as_ref()), self.aggregation.as_ref());
            let ((section, section_digest), rules) = section.zip(rules).ok_or(LedgerError::Internal("aggregate checked without a section"))?;
            let digest = aggregate::statement_digest(&self.params, section.root_suite, &aggregated);
            let fact = aggregate::root_fact(&digest, section_digest);
            if !self.proof_facts.contains(&fact) {
                rules.verifier.verify(&digest, section.count, &section.root_proof).map_err(|e| LedgerError::Aggregate(aggregate::AggregateReject::Root(e)))?;
                self.proof_facts.insert(fact);
            }
        }
        // Stake section, in order, against the parent state plus everything staged before it.
        let mut stage = stake::StakeStage::new(supply);
        for (index, tx) in held.stake.iter().enumerate() {
            self.stage_stake_tx(height, tx, Some(&held.digest.stake[index]), &mut stage, &mut seen).map_err(|reason| LedgerError::Stake { index, reason })?;
        }
        // Free registrations after the payments' ones, then the miner's.
        self.registry.stage_free(&stage.free_registrations, &mut registrations);
        if let Some(capability) = self.miner_capability_in_full(&note_openings) {
            self.registry.stage_miner(self.registry_params.as_ref(), self.params.chain_id, height, &capability, &mut registrations);
        }
        staged_nullifiers.extend_from_slice(&stage.nullifiers);
        fees = fees.checked_add(stage.fees).ok_or(LedgerError::Capacity)?;
        // Registration burns are part of the payments' fees and are destroyed: they leave the
        // supply and do not reach the miner.
        // Burn outputs were never fees; they leave the supply the same way.
        let burned = registrations.burned().ok_or(LedgerError::Capacity)?;
        if burned != 0 {
            fees = fees.checked_sub(u128::from(registrations.fee_burned)).ok_or(LedgerError::Internal("burn above fees"))?;
            stage.supply.burn(Amount::from_atomic(burned)).map_err(|e| LedgerError::Rewards(format!("burn: {e:?}")))?;
        }
        // Fees go to the miner: the miner note carries its share plus exactly these fees.
        let block_fees = u64::try_from(fees).map_err(|_| LedgerError::Capacity)?;
        self.rewards
            .check_fees_with_credits(&epoch_issue.budget(), block_fees, &reward_openings, credit_total)
            .map_err(LedgerError::Rewards)?;

        let mut notes = self.notes.clone();
        let mut origins = self.origins.clone();
        // A claim's note is an ordinary leaf: its credits waited out the maturity as credits.
        let mut created: Vec<(Digest64, u32, OriginKindClaim)> = body
            .reward_outputs
            .iter()
            .enumerate()
            .map(|(i, c)| (*c, self.params.protocol_version, if i < reward_notes { OriginKindClaim::Reward } else { OriginKindClaim::Ordinary }))
            .collect();
        created.extend(outputs.into_iter().map(|(c, v)| (c, v, OriginKindClaim::Ordinary)));
        created.extend(stage.leaves.iter().copied());
        // Duplicate-commitment rule: no leaf may already be in the tree or repeat in the block.
        let mut fresh: HashSet<Digest64> = HashSet::with_capacity(created.len());
        for (c, _, _) in &created {
            if self.committed(c)? || !fresh.insert(*c) {
                return Err(LedgerError::DuplicateCommitment(*c));
            }
        }
        self.append_leaves(&mut notes, &mut origins, height, &created)?;

        // Publish: one in-memory transition.
        let parent_state = self.parent_state_for(height);
        let previous = self.tip_entry();
        let mut acc_fields: Vec<Vec<u8>> = vec![previous.nullifier_acc.to_vec(), height.to_be_bytes().to_vec()];
        acc_fields.extend(staged_nullifiers.iter().map(|n| n.to_vec()));
        let acc_refs: Vec<&[u8]> = acc_fields.iter().map(Vec::as_slice).collect();
        let stake_acc = if held.stake.is_empty() {
            previous.stake_acc
        } else {
            let mut fields: Vec<Vec<u8>> = vec![previous.stake_acc.to_vec(), height.to_be_bytes().to_vec()];
            for tx in &held.stake {
                fields.push(vec![tx.kind as u8]);
                fields.push(Sha3_512::digest(&tx.statement).to_vec());
                fields.push(tx.reference_height.to_be_bytes().to_vec());
            }
            let refs: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
            hash(b"z0.ledger.stake-acc.v1", &refs)
        };
        let entry = HeightEntry {
            id,
            note_root: notes.snapshot().root(),
            note_count: notes.snapshot().leaf_count(),
            origin_root: origins.snapshot().root(),
            origin_count: origins.snapshot().leaf_count(),
            nullifier_acc: hash(b"z0.ledger.nullifier-acc.v1", &acc_refs),
            fees: previous.fees.checked_add(fees).ok_or(LedgerError::Capacity)?,
            supply: stage.supply,
            stake_acc,
        };
        // The only fallible publish step (a full tree) comes first, so a failure changes nothing.
        let registry_undo = self.registry.apply(height, registrations).map_err(LedgerError::Internal)?;
        let accounts_undo = match &self.account_params {
            Some(params) => self.accounts.apply(params, height, account_stage),
            None => self.accounts.apply(&accounts::RewardAccountParams { maturity_blocks: u64::MAX }, height, account_stage),
        };
        let finality_stage = std::mem::take(&mut stage.finality);
        let governance_undo = self.gov.apply(height, std::mem::take(&mut stage.governance));
        let stake_undo = self.stake.apply(stake::StakeStage { leaves: vec![], ..stage });
        let finality_undo = self.fin.apply(finality_stage);
        self.fin.set_heights(&finality_undo, height);
        let before = (std::mem::replace(&mut self.notes, notes), std::mem::replace(&mut self.origins, origins));
        let undo = Undo {
            frontiers: (self.undo.is_empty() || height % UNDO_FRONTIER_EVERY == 0).then(|| Box::new(before)),
            nullifiers: staged_nullifiers.clone(),
            created,
            stake: stake_undo,
            finality: finality_undo,
            registry: registry_undo,
            governance: governance_undo,
            accounts: accounts_undo,
        };
        self.nullifiers.extend(staged_nullifiers);
        self.commitments.extend(fresh);
        self.undo.push_back(undo);
        self.chain.push_back(entry);
        self.state_published(&id, parent_state);
        Ok(())
    }
}

/// SHA3-512 identity of a payment (statement, proof and reference height).
pub fn payment_id(tx: &PaymentTx) -> Digest64 {
    payment_id_from_digests(&Sha3_512::digest(&tx.statement).into(), &Sha3_512::digest(&tx.proof).into(), tx.reference_height, tx.proof_suite)
}

/// `payment_id` from the SHA3-512 digests of the statement and of the proof.
pub fn payment_id_from_digests(statement: &Digest64, proof: &Digest64, reference_height: u64, proof_suite: u16) -> Digest64 {
    let mut h = Sha3_512::new();
    h.update(b"z0.node.payment-id.v2");
    h.update(statement);
    h.update(proof);
    h.update(reference_height.to_be_bytes());
    // the default suite keeps the pre-suite id
    if proof_suite != DEFAULT_PROOF_SUITE {
        h.update(b"suite");
        h.update(proof_suite.to_be_bytes());
    }
    h.finalize().into()
}

/// Block identity: binds parent, height, consensus header commitment and every body byte (by hash).
pub fn block_id(parent: &BlockId, height: u64, body: &BlockBody) -> BlockId {
    block_id_full(parent, height, body, &[])
}

/// As `block_id`, with a stake section. A block without stake transactions has exactly the
/// `block_id` it had before staking existed; a stake section appends its own fields.
pub fn block_id_full(parent: &BlockId, height: u64, body: &BlockBody, stake: &[StakeTx]) -> BlockId {
    block_id_of_digest(parent, height, &BodyDigest::of(body, stake))
}

/// What a block id and a body root bind of one payment or stake transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxDigest {
    /// Stake kind byte; 0 for a payment.
    pub kind: u8,
    /// SHA3-512 of the canonical statement.
    pub statement: Digest64,
    /// SHA3-512 of the proof bytes.
    pub proof: Digest64,
    pub reference_height: u64,
    pub suite: u16,
}

/// A block body as its identity binds it: the reward outputs in full, everything else by
/// SHA3-512. Enough to recompute the block id and the header's body root without the
/// proofs, so a client that holds a header can check the statements it was given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BodyDigest {
    pub header_commitment: [u8; 64],
    pub reward_outputs: Vec<Digest64>,
    /// Digests of the reward openings in the encoding the block carries.
    pub reward_openings: Vec<Digest64>,
    pub payments: Vec<TxDigest>,
    pub stake: Vec<TxDigest>,
    pub aggregate: Option<aggregate::AggregateDigest>,
}

impl BodyDigest {
    pub fn of(body: &BlockBody, stake: &[StakeTx]) -> Self {
        let digest = |bytes: &[u8]| -> Digest64 { Sha3_512::digest(bytes).into() };
        Self {
            header_commitment: body.header_commitment,
            reward_outputs: body.reward_outputs.clone(),
            reward_openings: body.reward_openings.iter().map(|o| digest(o)).collect(),
            payments: body
                .payments
                .iter()
                .map(|t| TxDigest { kind: 0, statement: digest(&t.statement), proof: digest(&t.proof), reference_height: t.reference_height, suite: t.proof_suite })
                .collect(),
            stake: stake
                .iter()
                .map(|t| TxDigest { kind: t.kind as u8, statement: digest(&t.statement), proof: digest(&t.proof), reference_height: t.reference_height, suite: t.proof_suite })
                .collect(),
            aggregate: body.aggregate.as_ref().map(aggregate::AggregateSection::digest),
        }
    }

    /// Whether this is the digest of `body` and `stake`, where a transaction whose proof was
    /// left out (empty) may carry any proof digest.
    pub fn covers(&self, body: &BlockBody, stake: &[StakeTx]) -> bool {
        let mut of = Self::of(body, stake);
        let fill = |mine: &mut [TxDigest], given: &[TxDigest], empty: Vec<bool>| {
            for ((m, g), e) in mine.iter_mut().zip(given).zip(empty) {
                if e {
                    m.proof = g.proof;
                }
            }
        };
        fill(&mut of.payments, &self.payments, body.payments.iter().map(|t| t.proof.is_empty()).collect());
        fill(&mut of.stake, &self.stake, stake.iter().map(|t| t.proof.is_empty()).collect());
        of == *self
    }

    /// `(index, suite)` of the payments whose suite is not the default.
    pub fn payment_suites(&self) -> Vec<(u32, u16)> {
        Self::suites(&self.payments, DEFAULT_PROOF_SUITE)
    }

    /// `(index, suite)` of the stake transactions whose suite is not the default.
    pub fn stake_suites(&self) -> Vec<(u32, u16)> {
        Self::suites(&self.stake, stake::DEFAULT_STAKE_PROOF_SUITE)
    }

    fn suites(txs: &[TxDigest], default: u16) -> Vec<(u32, u16)> {
        txs.iter().enumerate().filter(|(_, t)| t.suite != default).map(|(i, t)| (i as u32, t.suite)).collect()
    }
}

/// `block_id_full` from the body's digest form.
pub fn block_id_of_digest(parent: &BlockId, height: u64, body: &BodyDigest) -> BlockId {
    let mut fields: Vec<Vec<u8>> = vec![
        parent.to_vec(),
        height.to_be_bytes().to_vec(),
        body.header_commitment.to_vec(),
        (body.reward_outputs.len() as u32).to_be_bytes().to_vec(),
    ];
    fields.extend(body.reward_outputs.iter().map(|c| c.to_vec()));
    fields.push((body.payments.len() as u32).to_be_bytes().to_vec());
    for tx in &body.payments {
        fields.push(tx.statement.to_vec());
        fields.push(tx.proof.to_vec());
        fields.push(tx.reference_height.to_be_bytes().to_vec());
    }
    fields.push((body.reward_openings.len() as u32).to_be_bytes().to_vec());
    fields.extend(body.reward_openings.iter().map(|o| o.to_vec()));
    if !body.stake.is_empty() {
        fields.push(b"stake.v1".to_vec());
        fields.push((body.stake.len() as u32).to_be_bytes().to_vec());
        for tx in &body.stake {
            fields.push(vec![tx.kind]);
            fields.push(tx.statement.to_vec());
            fields.push(tx.proof.to_vec());
            fields.push(tx.reference_height.to_be_bytes().to_vec());
        }
    }
    // Payment suites (AG-1): only payments of a non-default suite are listed, so a block whose
    // payments are all suite 1 has exactly the id it had before suites existed.
    let suites = body.payment_suites();
    if !suites.is_empty() {
        fields.push(b"payment-suites.v1".to_vec());
        fields.push((suites.len() as u32).to_be_bytes().to_vec());
        for (index, suite) in suites {
            fields.push(index.to_be_bytes().to_vec());
            fields.push(suite.to_be_bytes().to_vec());
        }
    }
    // Stake proof suites (AG-1): the same rule for the stake section.
    let stake_suites = body.stake_suites();
    if !stake_suites.is_empty() {
        fields.push(b"stake-suites.v1".to_vec());
        fields.push((stake_suites.len() as u32).to_be_bytes().to_vec());
        for (index, suite) in stake_suites {
            fields.push(index.to_be_bytes().to_vec());
            fields.push(suite.to_be_bytes().to_vec());
        }
    }
    // Aggregate section: absent from every block without aggregated payments.
    if let Some(a) = &body.aggregate {
        fields.push(b"payment-aggregate.v1".to_vec());
        fields.push(vec![a.version]);
        fields.push(a.root_suite.to_be_bytes().to_vec());
        fields.push(a.count.to_be_bytes().to_vec());
        fields.push(a.proof.to_vec());
    }
    let refs: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
    hash(b"z0.ledger.block-id.v1", &refs)
}

/// Proof-fact key including the suite (the default suite keeps the pre-suite key, so a proof
/// verified under one suite is never taken as verified under another).
/// Arguments: SHA3-512 of the statement and of the proof.
fn proof_fact_suite(statement: &Digest64, proof: &Digest64, context: &TransportContext, suite: u16) -> Digest64 {
    let base = proof_fact(statement, proof, context);
    if suite == DEFAULT_PROOF_SUITE {
        base
    } else {
        hash(b"z0.ledger.proof-fact-suite.v1", &[&base, &suite.to_be_bytes()])
    }
}

fn proof_fact(statement: &Digest64, proof: &Digest64, context: &TransportContext) -> Digest64 {
    hash(b"z0.ledger.proof-fact.v1", &[statement, proof, &encode_context(context)])
}

/// Canonical byte encoding of a `TransportContext` (used for proof-fact keys and test verifiers).
pub fn encode_context(c: &TransportContext) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + 4 + 32 + 64 + 8 + 64 + 8);
    out.extend_from_slice(&c.chain_id);
    out.extend_from_slice(&c.protocol_version.to_be_bytes());
    out.extend_from_slice(&c.validation_tag);
    out.extend_from_slice(&c.anchor);
    out.extend_from_slice(&c.origin_count.to_be_bytes());
    out.extend_from_slice(&c.origin_root);
    out.extend_from_slice(&c.parent_height.to_be_bytes());
    out
}

pub(crate) fn hash(domain: &[u8], fields: &[&[u8]]) -> Digest64 {
    let mut h = Sha3_512::new();
    h.update((domain.len() as u32).to_be_bytes());
    h.update(domain);
    for f in fields {
        h.update((f.len() as u64).to_be_bytes());
        h.update(f);
    }
    h.finalize().into()
}

#[cfg(test)]
mod tests;

/// Total fees (atoms) declared by these payments and stake transactions, for building a
/// template's miner note. Statements that do not decode count as zero here; the ledger's own
/// staging computes the authoritative total when the block is connected.
pub fn block_fees(payments: &[PaymentTx], stake: &[stake::StakeTx]) -> u64 {
    let mut total: u128 = 0;
    for tx in payments {
        if let Ok(s) = PaymentStatement::from_bytes(&tx.statement) {
            total += u128::from(s.native_fee.atomic());
        }
    }
    total += stake::stake_fees(stake);
    u64::try_from(total).unwrap_or(u64::MAX)
}
