//! Staking-checkpoint finality, stage S2a (`docs/finality.md`).
//!
//! Off unless [`crate::Ledger::set_finality`] is called before the first block (z0d: network.json
//! `finality`). Before `activation_height - R*K` nothing here changes a block, a block id, a
//! journal record or the state digest. From there, session-key registrations (attestations with a
//! session-key duty) are accepted; their registry is not part of the v4 digest. Votes and vote
//! evidence are accepted from `activation_height`, and the state digest is v5 from there.
//!
//! # Rules
//!
//! * Slots: checkpoint `C_s` is the block at height `s*N` (`N = checkpoint_interval`). Its id is
//!   `H("z0.ledger.checkpoint.v1", chain, s, block_id(s*N), block_id((s-1)*N))`, the epoch
//!   checkpoint id extended from epochs to slots, so a vote names a branch and not a height.
//!   The activation root `C_{a/N}` (`a = activation_height`, the start of a key period) is
//!   justified.
//! * Key period q is heights `[q*K, (q+1)*K)`, `K = key_period_blocks` (network parameter,
//!   default 60 = one hour; K divides the epoch and is a multiple of N). Its voter set is the
//!   session keys of the **registrations** for q accepted on this branch, indexed in block order.
//!   A registration is an attestation with duty `session_key_duty_id(q)` instead of the
//!   checkpoint duty: the same stake proof (bond in the epoch's snapshot, voting-key
//!   authorization, one vote nullifier per bond, epoch and duty), no claim paid. It is accepted
//!   in the R periods before q (`(q-R)*K <= h < q*K`), in blocks of one staking epoch only: the
//!   registration epoch `E(q) = ((q-1)*K - 60) / L`, the latest epoch with at least K
//!   attestation heights (`h >= E*L + 60`) before q starts, with that epoch's context. One
//!   epoch per period makes the vote nullifier unique per bond in the period, so a bond has at
//!   most one session key and one weight there. R is `registration_lead_periods` (default one
//!   epoch of periods, at least 1 + ceil(60/K)), so the registrations of an epoch can be proven
//!   together and released later by a light voter. A session key that repeats an earlier
//!   one of the same period gets no index (a copied key could otherwise reuse the owner's
//!   signatures for a second weight). A key's weight is its public denomination.
//! * Weekly keys, from `weekly_from` ([`FinalityParams::weekly_from`]): a registration with duty
//!   `week_key_duty_id(w)`, mined in the week before w and proven against the first epoch of
//!   that week, gives a session key that votes in every key period of week w
//!   ([`WEEK_EPOCHS`] staking epochs). Weekly and per-period keys are tallied apart.
//! * Quorum: a link is supermajority when `den * sum D(distinct counted keys) >= num * W` (default
//!   2/3), with W = `W_elig(E(q))`, the eligible weight of the registration epoch of the
//!   link's period: the full eligible weight, never the registered weight. The weekly tally uses
//!   W of the weekly registration epoch; a link is justified when either tally reaches the
//!   quorum, never their sum, and only while that epoch meets the stake floor. Being offline (no
//!   registration, no vote) is never an offence: it only leaves weight out of the numerator.
//! * Vote message: `m = H("z0.finality.vote.v1", chain, p, s, id_s, t, id_t)`, signed with
//!   ML-DSA-87 (FIPS 204 pure mode, hedged) under the context string `z0 finality vote v1`.
//! * Kind 5 `VoteBatch` (statement = header + entries, empty proof, reference height 0), in a
//!   block at height h: the period is `t*N / K`; `t*N + d <= h <= t*N + V` and `t*N < h`;
//!   `s < t`, `s >=` the root slot; both ids are this branch's checkpoint ids; the source is
//!   justified on this branch (an earlier batch of the same block counts); every signature
//!   verifies. A key that is ejected, or that already voted this exact link on this branch, is
//!   skipped (not an error). A key whose link is a double vote (same target slot, a different
//!   link) or a surround vote (`s1 < s2 < t2 < t1`, either way) against its own links on this
//!   branch makes the block invalid.
//! * When a link `s -> t` first reaches the quorum, `t` becomes justified, and if `t = s + 1`, `s`
//!   becomes final on this branch. The ledger never finalizes by itself: the node calls
//!   `Ledger::finalize(max(final checkpoint height, tip - depth))` (design section 2.7, `hard = max`).
//!   Justification, tallies, links and ejections are per branch and revert with their blocks.
//! * Kind 6 `VoteEvidence` (statement = two signed links + the key's registration statement,
//!   proof = the registration's proof, which may be empty when the registration is on this
//!   branch): two different links of one period, signed by the registration's session key, that
//!   form a double or surround vote. Accepted from activation until `EVIDENCE_EPOCHS` epochs after
//!   the period's epoch. Effect: the key is ejected on this branch (its later votes are ignored,
//!   its weight stays in the denominator). With `bond_forfeit` (registrations name their bond,
//!   see [`FinalityParams::bond_forfeit`]) the bond's exit tag is also slashed: it can never
//!   request an unbond or exit, it joins the ended set from the next epoch (no more attestations
//!   or registrations) and its weight leaves `W_elig`; every key it registered for the offence's
//!   period or later is ejected. Nothing else is ever punished.
//! * Places, from the first week with weekly keys ([`FinalityParams::places_at`]): a key
//!   has one place in a list for each bond size that registered it, and a bond removed from
//!   staking for a double attestation loses its own places while its keys stay. A key that
//!   several bonds registered is not stopped by what one of them does.
//! * A surround across key periods (the outer link of a later period, `s1 < s2 < t2 < t1`) is
//!   signed by two session keys. Evidence for it carries both registrations and is accepted only
//!   when both name the same bond (`bond_forfeit`). Unnamed registrations cannot be tied to one
//!   bond, so without `bond_forfeit` such a pair is not provable; the voter's journal refuses it
//!   across its own key changes.
//! * State is bounded: registrations and per-key links of periods that can no longer be voted
//!   (below `(F - V)/K - 1`, F the finalized height) and the tallies of links that can no longer
//!   take votes (`t*N + V <= F`) are pruned at `finalize`. F is local to a node, so validity never
//!   depends on it: a block at height h looks up registrations only of periods at or above
//!   `(h - 1 - V)/K - 1` (`retained_period`, never pruned since F <= h - 1), and tallies only of
//!   links it may vote (`t*N + V >= h > F`). Evidence against an older registration carries the
//!   registration's proof, like one from another branch.
//! * Messages, not signature bytes, are compared everywhere: hedged ML-DSA gives two different
//!   signatures on one message, and they count once.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use ml_dsa::{Keypair, MlDsa87, Signature, SigningKey, VerifyingKey};
use sha3::{Digest, Sha3_512};
use z0_relation::{ChainId, Digest64};
use z0_stake::AttestationStatement;
/// The session-key registration duty of a key period (re-exported for nodes and voters).
pub use z0_stake::session_key_duty_id;
use zeroize::Zeroizing;

use crate::stake::{StakeKind, StakeReject, StakeStage, StakeSummary, StakeTx, VoteRecord, ATTESTATION_START_OFFSET, EPOCH_BLOCKS};
use crate::{BlockId, LedgerError};

/// Default K: one hour of 60-second blocks. 10 minutes (K = 10) needs registrations six times
/// as often; it waits for the PQ+ZK stake suite (finality design section 3.3).
pub const DEFAULT_KEY_PERIOD_BLOCKS: u64 = 60;
/// The smallest R for K: every period must have registration blocks outside the first 60
/// blocks of an epoch, where attestations wait for the epoch checkpoint to be depth-final.
pub const fn min_registration_lead(key_period_blocks: u64) -> u64 {
    if key_period_blocks == 0 {
        return 0; // invalid K, refused by `validate`
    }
    1 + ATTESTATION_START_OFFSET.div_ceil(key_period_blocks)
}

/// The default R for K on the dev staking epoch (1440 blocks): one epoch of periods (24 for
/// K = 60), at least the minimum. A profile with another staking epoch uses
/// [`default_registration_lead_for`] with its own epoch length.
pub const fn default_registration_lead(key_period_blocks: u64) -> u64 {
    default_registration_lead_for(key_period_blocks, EPOCH_BLOCKS)
}

/// [`default_registration_lead`] for a profile's staking epoch of `epoch_blocks`.
pub const fn default_registration_lead_for(key_period_blocks: u64, epoch_blocks: u64) -> u64 {
    if key_period_blocks == 0 {
        return 0;
    }
    let day = epoch_blocks / key_period_blocks;
    let min = min_registration_lead(key_period_blocks);
    if day > min { day } else { min }
}

/// Rule set of network.json `finality.version`.
pub const FINALITY_VERSION: u32 = 1;
/// Signature suite 1: ML-DSA-87, pure mode, context [`VOTE_CONTEXT`].
pub const SIG_SUITE_ML_DSA_87: u8 = 1;
/// FIPS 204 context string of vote signatures.
pub const VOTE_CONTEXT: &[u8] = b"z0 finality vote v1";
/// FIPS 204 context string of a voting key's claim binding (`z0_stake::voter_binding_message`).
pub const BINDING_CONTEXT: &[u8] = b"z0 finality claim binding v1";
const VOTE_DOMAIN: &[u8] = b"z0.finality.vote.v1";
const KEY_ID_DOMAIN: &[u8] = b"z0.finality.session-key.v1";
const SIG_FACT_DOMAIN: &[u8] = b"z0.ledger.vote-signature-fact.v1";
/// Encoded vote header: `sig_suite u8 | period u64 | source_slot u64 | source_id | target_slot
/// u64 | target_id` (BE).
pub const VOTE_HEADER_BYTES: usize = 1 + 8 + 8 + 64 + 8 + 64;
/// ML-DSA-87 signature.
pub const VOTE_SIGNATURE_BYTES: usize = 4627;
/// ML-DSA-87 public key.
pub const SESSION_KEY_BYTES: usize = 2592;
/// One batch entry: `key_index u32 | signature`.
pub const VOTE_ENTRY_BYTES: usize = 4 + VOTE_SIGNATURE_BYTES;
/// Raw vote bytes (kind 5 statements) per block (design section 4.1).
pub const MAX_BLOCK_VOTE_BYTES: usize = 1024 * 1024;
/// Vote batches per block.
pub const MAX_BLOCK_VOTE_BATCHES: usize = 64;
/// Vote evidence transactions per block.
pub const MAX_BLOCK_VOTE_EVIDENCE: usize = 16;
/// A week of weekly session keys, in staking epochs.
pub const WEEK_EPOCHS: u64 = 7;
/// Evidence is accepted for this many epochs after the epoch of the offence's period (U = 7, D5).
pub const EVIDENCE_EPOCHS: u64 = 7;
// A registration for period q is accepted only while the bond's tag is not in the ended set of
// the registration epoch E <= epoch(q), so its unbond request is mined in E or later and its exit
// opens at E + 1 + U at the earliest. Evidence stays valid through epoch(q) + EVIDENCE_EPOCHS >=
// E + U: an offender cannot leave before its offence can no longer be proven.
const _: () = assert!(EVIDENCE_EPOCHS >= z0_stake::UNLOCK_LAG_EPOCHS);
/// Largest kind 5 or kind 6 statement.
pub const MAX_VOTE_STATEMENT_BYTES: usize = MAX_BLOCK_VOTE_BYTES;

/// Parameters of network.json `finality` that are consensus (the node adds its own policy).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FinalityParams {
    pub version: u32,
    /// First height at which the rules apply: the start of a key period (so a multiple of the
    /// interval) in epoch 1 or later.
    pub activation_height: u64,
    /// N: a checkpoint every N blocks.
    pub checkpoint_interval: u64,
    /// K: the lifetime of one session key, in blocks (a divisor of the epoch, a multiple of N).
    pub key_period_blocks: u64,
    /// R: a registration for period q is accepted in the R periods before q (in blocks of its
    /// registration epoch), so a wallet can pre-prove an epoch of registrations and hand them
    /// to a voter that only signs. `min_registration_lead() <= R <= 1440/K + min_registration_lead()`
    /// (`default_registration_lead(K)` = max(1440/K, the minimum): 24 for K = 60).
    pub registration_lead_periods: u64,
    /// d: votes for `C_t` are valid from height `t*N + d` (d >= 1).
    pub vote_delay: u64,
    /// V: votes for `C_t` are valid up to height `t*N + V`.
    pub vote_window: u64,
    /// Quorum `num/den` of `W_elig(p - 1)`.
    pub quorum_numerator: u64,
    pub quorum_denominator: u64,
    /// First height at which votes and evidence are refused again (rollback, design section 5.7).
    pub deactivation_height: Option<u64>,
    /// Stake floor `num/den`: the links of a key period justify only while `W_elig` of its
    /// registration epoch is at least this share of everything issued by the start of that
    /// epoch. Numerator 0: no floor.
    pub stake_floor_numerator: u64,
    pub stake_floor_denominator: u64,
    /// The floor also needs this many eligible bonds in the registration epoch. 0: no count.
    pub stake_floor_bonds: u64,
    /// Registrations name their bond (open-ended bonds only): the registration's checkpoint id
    /// is the bond's exit tag and its ended root is [`z0_stake::pinned_ended_root`] of that tag,
    /// so the stake proof shows which bond the session key speaks for. A proven double or
    /// surround vote then forfeits that bond. The cost: the registrations of one bond carry the
    /// same tag and are linkable to each other and to its unbond request and exit.
    pub bond_forfeit: bool,
    /// First height of weekly session keys: from here a key may also vote for a whole
    /// week ([`WEEK_EPOCHS`] staking epochs). Weekly keys vote in a tally of their own; a link
    /// is justified when either tally reaches the quorum, never their sum, since a bond may hold
    /// a key of each kind. The start of a week, at or above the activation and two weeks. Its
    /// keys are registered in the week before ([`Self::weekly_start`]).
    pub weekly_from: Option<u64>,
}

impl FinalityParams {
    /// The design's S2a values at `activation_height`: N = 10, K = 60 (one hour), d = 1,
    /// V = 120, 2/3.
    pub fn dev(activation_height: u64) -> Self {
        Self {
            version: FINALITY_VERSION,
            activation_height,
            checkpoint_interval: 10,
            key_period_blocks: DEFAULT_KEY_PERIOD_BLOCKS,
            registration_lead_periods: default_registration_lead(DEFAULT_KEY_PERIOD_BLOCKS),
            vote_delay: 1,
            vote_window: 120,
            quorum_numerator: 2,
            quorum_denominator: 3,
            deactivation_height: None,
            stake_floor_numerator: 0,
            stake_floor_denominator: 1,
            stake_floor_bonds: 0,
            bond_forfeit: false,
            weekly_from: None,
        }
    }

    /// [`Self::validate_for`] the dev epoch (1440 blocks).
    pub fn validate(&self) -> Result<(), String> {
        self.validate_for(EPOCH_BLOCKS)
    }

    /// Valid for a chain whose staking epoch is `epoch_blocks` (the emission profile's).
    pub fn validate_for(&self, epoch_blocks: u64) -> Result<(), String> {
        let l = epoch_blocks;
        if self.version != FINALITY_VERSION {
            return Err(format!("finality.version {} is not supported (only {FINALITY_VERSION})", self.version));
        }
        let n = self.checkpoint_interval;
        if l == 0 || n == 0 || n > l {
            return Err(format!("finality.checkpoint_interval must be 1..={l}"));
        }
        let k = self.key_period_blocks;
        if k < n || k % n != 0 || l % k != 0 {
            return Err(format!("finality.key_period_blocks must divide {l} and be a multiple of checkpoint_interval"));
        }
        let min = min_registration_lead(k);
        if self.registration_lead_periods < min || self.registration_lead_periods > l / k + min {
            return Err(format!("finality.registration_lead_periods must be {min}..={}", l / k + min));
        }
        if self.activation_height < l || self.activation_height % k != 0 {
            return Err(format!("finality.activation_height must be the start of a key period (a multiple of {k}) at or above {l}"));
        }
        if self.vote_delay == 0 || self.vote_delay > self.vote_window || self.vote_window > l {
            return Err(format!("finality: need 1 <= vote_delay <= vote_window <= {l}"));
        }
        let (num, den) = (self.quorum_numerator, self.quorum_denominator);
        if num == 0 || den == 0 || num >= den || num.checked_mul(2).is_none_or(|x| x <= den) {
            return Err("finality.quorum must be a fraction above 1/2 and below 1".into());
        }
        if self.deactivation_height.is_some_and(|d| d <= self.activation_height) {
            return Err("finality.deactivation_height must be above activation_height".into());
        }
        if self.stake_floor_denominator == 0 || self.stake_floor_numerator > self.stake_floor_denominator {
            return Err("finality.min_stake_share must be a fraction of at most 1".into());
        }
        if let Some(w) = self.weekly_from {
            let week = WEEK_EPOCHS * l;
            if w % week != 0 || w < self.activation_height || w < 2 * week || self.deactivation_height.is_some_and(|d| d <= w) {
                return Err(format!("finality.weekly_from must be a multiple of {week} at or above the activation and {}", 2 * week));
            }
        }
        Ok(())
    }

    /// Slot of the activation root (justified by definition).
    pub fn root_slot(&self) -> u64 {
        self.activation_height / self.checkpoint_interval
    }

    pub fn slot_height(&self, slot: u64) -> Option<u64> {
        slot.checked_mul(self.checkpoint_interval)
    }

    pub fn slot_of(&self, height: u64) -> u64 {
        height / self.checkpoint_interval
    }

    /// Key period of a height.
    pub fn period_of(&self, height: u64) -> u64 {
        height / self.key_period_blocks
    }

    /// R: registrations for period q are accepted in periods q - R .. q - 1.
    pub fn registration_lead(&self) -> u64 {
        self.registration_lead_periods
    }

    /// The key period a registration in a block at `height` with duty `duty` is for, if any, on
    /// a chain whose staking epoch is `epoch_blocks`.
    pub fn registration_period(&self, duty: &[u8; 32], height: u64, epoch_blocks: u64) -> Option<u64> {
        let epoch = height.checked_div(epoch_blocks)?;
        let first = self.period_of(height) + 1;
        (first..first + self.registration_lead())
            .find(|q| self.period_votes(*q) && self.registration_epoch_for(*q, epoch_blocks) == Some(epoch) && z0_stake::session_key_duty_id(*q) == *duty)
    }

    /// Whether period q can carry votes (it ends after activation and starts before deactivation):
    /// only such periods accept registrations.
    pub fn period_votes(&self, q: u64) -> bool {
        let k = self.key_period_blocks;
        q.saturating_add(1).saturating_mul(k) > self.activation_height && self.deactivation_height.is_none_or(|d| q.saturating_mul(k) < d)
    }

    /// The registration epoch of period q (dev epoch; see [`Self::registration_epoch_for`]).
    pub fn registration_epoch(&self, q: u64) -> Option<u64> {
        self.registration_epoch_for(q, EPOCH_BLOCKS)
    }

    /// The one staking epoch (of `epoch_blocks` blocks) whose blocks register for period q: the
    /// latest epoch with at least K attestation heights before q starts. A vote nullifier is
    /// per bond, epoch and duty, so with one epoch per period it is one per bond in the period.
    /// `None` for the periods of epoch 0, which has no attestations.
    pub fn registration_epoch_for(&self, q: u64, epoch_blocks: u64) -> Option<u64> {
        let previous = q.checked_sub(1)?.checked_mul(self.key_period_blocks)?;
        let epoch = previous.checked_sub(ATTESTATION_START_OFFSET)?.checked_div(epoch_blocks)?;
        (epoch > 0).then_some(epoch)
    }

    /// First and last height of the blocks that may register for period q, if any.
    pub fn registration_heights_for(&self, q: u64, epoch_blocks: u64) -> Option<(u64, u64)> {
        let epoch = self.registration_epoch_for(q, epoch_blocks)?;
        let k = self.key_period_blocks;
        let start = epoch.checked_mul(epoch_blocks)?;
        let first = q.saturating_sub(self.registration_lead()).checked_mul(k)?.max(start.checked_add(ATTESTATION_START_OFFSET)?);
        let end = q.checked_mul(k)?.min(start.checked_add(epoch_blocks)?);
        (self.period_votes(q) && first < end).then(|| (first, end - 1))
    }

    /// The week of a height on a chain whose staking epoch is `epoch_blocks`.
    pub fn week_of(&self, height: u64, epoch_blocks: u64) -> u64 {
        height / (WEEK_EPOCHS * epoch_blocks)
    }

    /// The week key period q belongs to.
    pub fn week_of_period(&self, q: u64, epoch_blocks: u64) -> u64 {
        q.saturating_mul(self.key_period_blocks) / (WEEK_EPOCHS * epoch_blocks)
    }

    /// Whether week `week` has weekly keys.
    pub fn weekly_week(&self, week: u64, epoch_blocks: u64) -> bool {
        let start = week.saturating_mul(WEEK_EPOCHS * epoch_blocks);
        self.weekly_from.is_some_and(|w| start >= w) && self.deactivation_height.is_none_or(|d| start < d)
    }

    /// The staking epoch whose bond snapshot a weekly registration for `week` proves against:
    /// the first epoch of the week before.
    pub fn week_registration_epoch(&self, week: u64) -> Option<u64> {
        week.checked_sub(1)?.checked_mul(WEEK_EPOCHS).filter(|e| *e > 0)
    }

    /// The week a weekly registration with duty `duty` in a block at `height` is for, if any:
    /// the next week, from the 60th block of its registration epoch to the end of this week,
    /// or this week itself in any of its epochs but the last, for a key that votes from the
    /// next epoch on ([`Self::weekly_active_below`]). Both prove against the same epoch.
    pub fn weekly_registration_week(&self, duty: &[u8; 32], height: u64, epoch_blocks: u64) -> Option<u64> {
        let this = self.week_of(height, epoch_blocks);
        let last_epoch = height / epoch_blocks + 1 == (this + 1) * WEEK_EPOCHS;
        [this.checked_add(1), (!last_epoch).then_some(this)].into_iter().flatten().find(|&week| {
            let Some(epoch) = self.week_registration_epoch(week) else { return false };
            let open = epoch.saturating_mul(epoch_blocks).saturating_add(ATTESTATION_START_OFFSET);
            self.weekly_week(week, epoch_blocks) && height >= open && z0_stake::week_key_duty_id(week) == *duty
        })
    }

    /// A weekly key votes in key period `q` when its registration is in a block below this
    /// height: the first block of the period's epoch. A key registered the week before always
    /// is; one registered in its own week votes from the next epoch.
    pub fn weekly_active_below(&self, q: u64, epoch_blocks: u64) -> u64 {
        q.saturating_mul(self.key_period_blocks) / epoch_blocks * epoch_blocks
    }

    /// Whether a block at `height` counts voting places by bond: a key once for each bond size
    /// in a list, and a removed bond's places instead of its keys.
    pub fn places_at(&self, height: u64) -> bool {
        self.weekly_from.is_some_and(|w| height >= w)
    }

    /// First height whose blocks may hold weekly data: the start of the week before the first
    /// week with weekly keys, the week their registrations open in.
    pub fn weekly_start(&self, epoch_blocks: u64) -> Option<u64> {
        self.weekly_from.map(|w| w.saturating_sub(WEEK_EPOCHS * epoch_blocks))
    }

    /// Whether a chain whose tip is at `height` has reached [`Self::weekly_start`].
    pub fn weekly_started(&self, height: u64, epoch_blocks: u64) -> bool {
        self.weekly_start(epoch_blocks).is_some_and(|s| height >= s)
    }

    /// Whether blocks at `height` may carry votes and evidence.
    pub fn active_at(&self, height: u64) -> bool {
        self.activation_height <= height && self.deactivation_height.is_none_or(|d| height < d)
    }

    /// `den * weight >= num * total`, with `total > 0`.
    pub fn is_quorum(&self, weight: u64, total: u64) -> bool {
        total > 0 && u128::from(self.quorum_denominator) * u128::from(weight) >= u128::from(self.quorum_numerator) * u128::from(total)
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.version.to_be_bytes());
        for v in [
            self.activation_height,
            self.checkpoint_interval,
            self.key_period_blocks,
            self.registration_lead_periods,
            self.vote_delay,
            self.vote_window,
            self.quorum_numerator,
            self.quorum_denominator,
        ] {
            out.extend_from_slice(&v.to_be_bytes());
        }
        out.extend_from_slice(&self.deactivation_height.unwrap_or(u64::MAX).to_be_bytes());
        // Appended only when set: parameters without a floor encode as before.
        if self.stake_floor_numerator != 0 {
            out.extend_from_slice(&self.stake_floor_numerator.to_be_bytes());
            out.extend_from_slice(&self.stake_floor_denominator.to_be_bytes());
        }
        if self.bond_forfeit {
            out.extend_from_slice(b"bond-forfeit");
        }
        if self.stake_floor_bonds != 0 {
            out.extend_from_slice(b"floor-bonds");
            out.extend_from_slice(&self.stake_floor_bonds.to_be_bytes());
        }
        out
    }

    /// [`Self::encode`] for the finality digest of a tip at `height`: the weekly start is bound
    /// from [`Self::weekly_start`] on, so a chain below it hashes the rules it had before
    /// weekly keys existed.
    fn encode_at(&self, height: u64, epoch_blocks: u64) -> Vec<u8> {
        let mut out = self.encode();
        if let Some(w) = self.weekly_from.filter(|_| self.weekly_started(height, epoch_blocks)) {
            out.extend_from_slice(b"weekly");
            out.extend_from_slice(&w.to_be_bytes());
        }
        out
    }
}

/// Why a vote, a vote batch or vote evidence was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VoteReject {
    /// No finality rules, or the block height is outside activation .. deactivation.
    NotActive,
    BadEncoding,
    UnknownSigSuite,
    /// `s >= t`, a source below the root slot, or a nonzero reference height or proof.
    BadLink,
    WrongPeriod,
    /// The block is outside `t*N + d ..= t*N + V`.
    OutsideWindow,
    /// A checkpoint id is not this branch's.
    WrongCheckpoint,
    SourceNotJustified,
    /// The key index is not in the period's voter set.
    UnknownKey,
    BadSignature,
    DoubleVote,
    SurroundVote,
    /// Pool admission only (blocks skip such entries): the key is ejected.
    KeyEjected,
    /// Pool admission only: the key already voted this link on this branch.
    AlreadyCounted,
    /// The block's vote bytes, batches or evidence exceed the per-block limits.
    BlockLimit,
    /// Evidence: the two links are not a double or surround vote of one period.
    NotAnOffence,
    /// Evidence: the registration does not decode, is for another period, or is not proven.
    BadRegistration,
    EvidenceExpired,
    AlreadyEjected,
}

/// One link `source -> target` of key period `period`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VoteLink {
    pub sig_suite: u8,
    pub period: u64,
    pub source_slot: u64,
    pub source_id: Digest64,
    pub target_slot: u64,
    pub target_id: Digest64,
}

impl VoteLink {
    pub fn to_bytes(&self) -> [u8; VOTE_HEADER_BYTES] {
        let mut out = [0u8; VOTE_HEADER_BYTES];
        out[0] = self.sig_suite;
        out[1..9].copy_from_slice(&self.period.to_be_bytes());
        out[9..17].copy_from_slice(&self.source_slot.to_be_bytes());
        out[17..81].copy_from_slice(&self.source_id);
        out[81..89].copy_from_slice(&self.target_slot.to_be_bytes());
        out[89..153].copy_from_slice(&self.target_id);
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != VOTE_HEADER_BYTES {
            return None;
        }
        let u = |r: std::ops::Range<usize>| u64::from_be_bytes(b[r].try_into().unwrap());
        Some(Self {
            sig_suite: b[0],
            period: u(1..9),
            source_slot: u(9..17),
            source_id: b[17..81].try_into().ok()?,
            target_slot: u(81..89),
            target_id: b[89..153].try_into().ok()?,
        })
    }

    /// The signed message `H("z0.finality.vote.v1", chain, p, s, id_s, t, id_t)`.
    pub fn message(&self, chain: &ChainId) -> Digest64 {
        crate::hash(
            VOTE_DOMAIN,
            &[chain, &self.period.to_be_bytes(), &self.source_slot.to_be_bytes(), &self.source_id, &self.target_slot.to_be_bytes(), &self.target_id],
        )
    }

    /// `self` surrounds `inner`: `s_self < s_inner < t_inner < t_self`.
    pub fn surrounds(&self, inner: &VoteLink) -> bool {
        self.source_slot < inner.source_slot && inner.target_slot < self.target_slot
    }
}

/// The two kinds of session-key offence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Offence {
    /// Two different links with the same target slot.
    Double,
    /// One link surrounds the other.
    Surround,
}

/// Whether two links of one key form an offence (they must be of the same period).
pub fn offence(a: &VoteLink, b: &VoteLink) -> Option<Offence> {
    if a.period != b.period || a == b {
        return None;
    }
    if a.target_slot == b.target_slot {
        return Some(Offence::Double);
    }
    (a.surrounds(b) || b.surrounds(a)).then_some(Offence::Surround)
}

/// Whether two links of one weekly key form an offence. They may be of two periods of its week
/// (the caller checks the week). Two links of the same slots for different checkpoints are a
/// double vote, as in [`offence`].
fn week_offence(a: &VoteLink, b: &VoteLink) -> bool {
    a != b && (a.target_slot == b.target_slot || a.surrounds(b) || b.surrounds(a))
}

/// Offence between links given as slots only (the links of one key on one branch, where the
/// slot determines the checkpoint).
fn slot_offence(a: (u64, u64), b: (u64, u64)) -> Option<Offence> {
    if a == b {
        return None;
    }
    if a.1 == b.1 {
        return Some(Offence::Double);
    }
    let s = |o: (u64, u64), i: (u64, u64)| o.0 < i.0 && i.1 < o.1;
    (s(a, b) || s(b, a)).then_some(Offence::Surround)
}

/// A kind 5 statement: one link and the signatures of some keys of its period.
///
/// Encoding: `header (VOTE_HEADER_BYTES) | count u32 BE (>= 1) | (key_index u32 BE | signature)*`,
/// strictly increasing key indices. A single vote on the wire is a batch with one entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoteBatch {
    pub link: VoteLink,
    pub entries: Vec<(u32, Vec<u8>)>,
}

impl VoteBatch {
    pub fn single(link: VoteLink, key_index: u32, signature: Vec<u8>) -> Self {
        Self { link, entries: vec![(key_index, signature)] }
    }

    pub fn encoded_len(entries: usize) -> usize {
        VOTE_HEADER_BYTES + 4 + entries * VOTE_ENTRY_BYTES
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::encoded_len(self.entries.len()));
        out.extend_from_slice(&self.link.to_bytes());
        out.extend_from_slice(&(self.entries.len() as u32).to_be_bytes());
        for (i, sig) in &self.entries {
            out.extend_from_slice(&i.to_be_bytes());
            out.extend_from_slice(sig);
        }
        out
    }

    /// Strict decode: canonical, exact length, at least one entry, increasing indices.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < VOTE_HEADER_BYTES + 4 || b.len() > MAX_VOTE_STATEMENT_BYTES {
            return None;
        }
        let link = VoteLink::from_bytes(&b[..VOTE_HEADER_BYTES])?;
        let n = u32::from_be_bytes(b[VOTE_HEADER_BYTES..VOTE_HEADER_BYTES + 4].try_into().ok()?) as usize;
        if n == 0 || b.len() != Self::encoded_len(n) {
            return None;
        }
        let mut entries = Vec::with_capacity(n);
        let mut at = VOTE_HEADER_BYTES + 4;
        for _ in 0..n {
            let i = u32::from_be_bytes(b[at..at + 4].try_into().ok()?);
            if entries.last().is_some_and(|(last, _)| *last >= i) {
                return None;
            }
            entries.push((i, b[at + 4..at + VOTE_ENTRY_BYTES].to_vec()));
            at += VOTE_ENTRY_BYTES;
        }
        Some(Self { link, entries })
    }

    pub fn to_tx(&self) -> StakeTx {
        StakeTx::new(StakeKind::VoteBatch, self.to_bytes(), vec![], 0)
    }
}

/// A kind 6 statement: two links signed by one session key, and that key's registration; or a
/// surround across key periods, signed by two session keys of one bond, with both registrations.
///
/// Encoding: `header_1 | signature_1 | header_2 | signature_2 | registration length u32 BE |
/// registration (canonical AttestationStatement)`, then for the second key only
/// `registration length u32 BE | registration`. With one registration the transaction's proof
/// is its stake proof, or empty when it is on the including branch. With two it is empty (both
/// on the branch) or `length u32 BE | proof_1 | proof_2`, an empty part for one on the branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoteEvidence {
    pub first: (VoteLink, Vec<u8>),
    pub second: (VoteLink, Vec<u8>),
    pub registration: Vec<u8>,
    /// The registration of the key that signed `second`, when it is another key of the same
    /// bond (another key period). Only registrations that name their bond can be paired.
    pub second_registration: Option<Vec<u8>>,
}

impl VoteEvidence {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (link, sig) in [&self.first, &self.second] {
            out.extend_from_slice(&link.to_bytes());
            out.extend_from_slice(sig);
        }
        for r in std::iter::once(&self.registration).chain(&self.second_registration) {
            out.extend_from_slice(&(r.len() as u32).to_be_bytes());
            out.extend_from_slice(r);
        }
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let one = VOTE_HEADER_BYTES + VOTE_SIGNATURE_BYTES;
        if b.len() < 2 * one + 4 || b.len() > MAX_VOTE_STATEMENT_BYTES {
            return None;
        }
        let part = |at: usize| -> Option<(VoteLink, Vec<u8>)> {
            Some((VoteLink::from_bytes(&b[at..at + VOTE_HEADER_BYTES])?, b[at + VOTE_HEADER_BYTES..at + one].to_vec()))
        };
        let (first, second) = (part(0)?, part(one)?);
        let mut rest = &b[2 * one..];
        let mut regs = vec![];
        while !rest.is_empty() && regs.len() < 2 {
            let n = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?) as usize;
            regs.push(rest.get(4..4 + n)?.to_vec());
            rest = &rest[4 + n..];
        }
        if !rest.is_empty() {
            return None;
        }
        let mut regs = regs.into_iter();
        Some(Self { first, second, registration: regs.next()?, second_registration: regs.next() })
    }

    pub fn to_tx(&self, registration_proof: Vec<u8>) -> StakeTx {
        StakeTx::new(StakeKind::VoteEvidence, self.to_bytes(), registration_proof, 0)
    }

    /// The proof field for evidence with two registrations.
    pub fn pair_proof(first: &[u8], second: &[u8]) -> Vec<u8> {
        if first.is_empty() && second.is_empty() {
            return vec![];
        }
        [&(first.len() as u32).to_be_bytes()[..], first, second].concat()
    }
}

fn split_pair_proof(p: &[u8]) -> Option<(&[u8], &[u8])> {
    if p.is_empty() {
        return Some((&[], &[]));
    }
    let n = u32::from_be_bytes(p.get(..4)?.try_into().ok()?) as usize;
    Some((p.get(4..4 + n)?, &p[4 + n..]))
}

/// Whether two links signed by two keys of one bond in different key periods form a surround.
/// A double vote needs one target slot, hence one period and one key.
pub fn cross_period_surround(a: &VoteLink, b: &VoteLink) -> bool {
    a.period != b.period && (a.surrounds(b) || b.surrounds(a))
}

/// Identity of a session public key.
pub fn key_id(public_key: &[u8]) -> Digest64 {
    crate::hash(KEY_ID_DOMAIN, &[public_key])
}

/// Signs votes with a session key (the staking daemon derives the 32-byte ML-DSA seed).
pub struct VoteSigner(SigningKey<MlDsa87>);

impl VoteSigner {
    /// The ML-DSA-87 key of `seed` (FIPS 204 KeyGen seed; the same key as
    /// `z0_crypto::AuthorizationKey::from_backup_seed` of that seed).
    pub fn from_seed(seed: &Zeroizing<[u8; 32]>) -> Self {
        let mut typed = Zeroizing::new(ml_dsa::Seed::default());
        typed.as_mut_slice().copy_from_slice(seed.as_slice());
        Self(SigningKey::from_seed(&typed))
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.0.verifying_key().encode().to_vec()
    }

    /// Hedged signature on `link.message(chain)`.
    pub fn sign(&self, chain: &ChainId, link: &VoteLink) -> Result<Vec<u8>, String> {
        let m = link.message(chain);
        self.0
            .expanded_key()
            .sign_randomized(&m, VOTE_CONTEXT, &mut getrandom::SysRng)
            .map(|s| s.encode().to_vec())
            .map_err(|_| "operating system entropy unavailable".to_string())
    }

    /// Hedged signature on a claim binding message, under [`BINDING_CONTEXT`].
    pub fn sign_binding(&self, message: &Digest64) -> Result<Vec<u8>, String> {
        self.0
            .expanded_key()
            .sign_randomized(message, BINDING_CONTEXT, &mut getrandom::SysRng)
            .map(|s| s.encode().to_vec())
            .map_err(|_| "operating system entropy unavailable".to_string())
    }
}

/// Verify a voting key's claim binding signature.
pub fn verify_binding(public_key: &[u8], message: &Digest64, signature: &[u8]) -> bool {
    if public_key.len() != SESSION_KEY_BYTES || signature.len() != VOTE_SIGNATURE_BYTES {
        return false;
    }
    let Ok(encoded) = ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(public_key) else { return false };
    let key = VerifyingKey::<MlDsa87>::decode(&encoded);
    let Ok(sig) = Signature::<MlDsa87>::try_from(signature) else { return false };
    key.verify_with_context(message, BINDING_CONTEXT, &sig)
}

/// Verify a vote signature (suite 1).
pub fn verify_vote(public_key: &[u8], chain: &ChainId, link: &VoteLink, signature: &[u8]) -> bool {
    if link.sig_suite != SIG_SUITE_ML_DSA_87 || public_key.len() != SESSION_KEY_BYTES || signature.len() != VOTE_SIGNATURE_BYTES {
        return false;
    }
    let Ok(encoded) = ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(public_key) else { return false };
    let key = VerifyingKey::<MlDsa87>::decode(&encoded);
    let Ok(sig) = Signature::<MlDsa87>::try_from(signature) else { return false };
    key.verify_with_context(&link.message(chain), VOTE_CONTEXT, &sig)
}

/// A registered session key (from an accepted attestation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    pub key_id: Digest64,
    pub public_key: Vec<u8>,
    pub denomination: u64,
    /// Height of the block with the registration.
    pub height: u64,
    /// The staking epoch the registration proved eligibility for.
    pub epoch: u64,
    /// The registration's vote nullifier (one per bond, epoch and key period; a period has one
    /// registration epoch, so one per bond among the period's registrations).
    pub vote_nullifier: Digest64,
    /// The bond's exit tag, when registrations name their bond (`bond_forfeit`).
    pub bond: Option<Digest64>,
}

/// A counted vote towards a claim: key period, key id and the denomination of the bond the
/// key was registered for.
pub(crate) type Voted = (u64, Digest64, u64);

/// Votes counted for one link on the active branch: per-period keys in `weight` and `count`,
/// weekly keys in `weekly_weight` and `weekly_count`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkTally {
    pub weight: u64,
    pub count: u64,
    pub weekly_weight: u64,
    pub weekly_count: u64,
}

impl LinkTally {
    fn is_empty(&self) -> bool {
        self.count == 0 && self.weekly_count == 0
    }
}

/// One voter of a period, as `Ledger::vote_keys` lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoteKey {
    pub index: u32,
    pub key_id: Digest64,
    pub public_key: Vec<u8>,
    pub denomination: u64,
    pub height: u64,
    pub ejected: bool,
    /// A weekly key: its index follows the period's own keys.
    pub weekly: bool,
}

/// Per-branch finality state of the active chain.
#[derive(Default)]
pub(crate) struct FinalityState {
    /// Registrations by the key period they are for, block order.
    registrations: BTreeMap<u64, Vec<Registration>>,
    /// Weekly registrations by week, block order.
    weekly: BTreeMap<u64, Vec<Registration>>,
    /// Justified slots (the root is implicit) -> height of the block that justified them.
    justified: BTreeMap<u64, u64>,
    final_slot: Option<u64>,
    tallies: BTreeMap<(u64, u64), LinkTally>,
    /// (period, key index) -> its counted links (source slot, target slot).
    links: HashMap<(u64, u32), Vec<(u64, u64)>>,
    link_count: u64,
    /// Ejected key ids -> height of the evidence.
    ejected: BTreeMap<Digest64, u64>,
    /// Every key with a counted vote in a key period, with the denomination it voted for,
    /// from the epoch before duty-weighted claims start; kept while a claim may still name
    /// the key.
    voted: BTreeSet<Voted>,
    /// The public keys of the keys in `voted`.
    voter_keys: BTreeMap<Digest64, Vec<u8>>,
    /// (claim epoch, key id) of the voting keys that back an accepted claim.
    claimed: BTreeSet<(u64, Digest64)>,
}

#[derive(Default)]
pub(crate) struct FinalityUndo {
    registrations: Vec<u64>,
    weekly: Vec<u64>,
    justified: Vec<u64>,
    final_slot: Option<u64>,
    tallies: Vec<((u64, u64), LinkTally)>,
    links: Vec<(u64, u32)>,
    ejected: Vec<Digest64>,
    voted: Vec<Voted>,
    voter_keys: Vec<Digest64>,
    claimed: Vec<(u64, Digest64)>,
}

/// Block-local finality effects, checked against the committed state plus the stage.
#[derive(Clone, Default)]
pub(crate) struct FinalityStage {
    pub(crate) registrations: Vec<(u64, Registration)>,
    pub(crate) weekly: Vec<(u64, Registration)>,
    tallies: BTreeMap<(u64, u64), LinkTally>,
    links: Vec<((u64, u32), (u64, u64))>,
    justified: Vec<u64>,
    final_slot: Option<u64>,
    ejected: Vec<Digest64>,
    vote_bytes: usize,
    batches: usize,
    evidence: usize,
    pub(crate) voted: Vec<Voted>,
    pub(crate) voter_keys: Vec<(Digest64, Vec<u8>)>,
    pub(crate) claimed: Vec<(u64, Digest64)>,
}

/// `list` with each key once, or with `by_size` once for each bond size that registered it.
fn distinct<'a>(list: impl Iterator<Item = &'a Registration>, by_size: bool) -> impl Iterator<Item = &'a Registration> {
    let mut seen = HashSet::new();
    list.filter(move |r| seen.insert((r.key_id, if by_size { r.denomination } else { 0 })))
}

impl FinalityState {
    /// The voters of period `period`: its own keys, then the keys of `week` registered below
    /// the given height (each list without repeats, see [`distinct`]), flagged weekly.
    fn voters(&self, period: u64, week: Option<(u64, u64)>, by_size: bool) -> Vec<(&Registration, bool)> {
        let own = distinct(self.registrations.get(&period).into_iter().flatten(), by_size).map(|r| (r, false));
        let weekly = week.into_iter().flat_map(|(w, below)| distinct(self.weekly.get(&w).into_iter().flatten().filter(move |r| r.height < below), true)).map(|r| (r, true));
        own.chain(weekly).collect()
    }

    pub(crate) fn apply(&mut self, stage: FinalityStage) -> FinalityUndo {
        let mut undo = FinalityUndo { final_slot: self.final_slot, ..FinalityUndo::default() };
        for (epoch, r) in stage.registrations {
            self.registrations.entry(epoch).or_default().push(r);
            undo.registrations.push(epoch);
        }
        for (week, r) in stage.weekly {
            self.weekly.entry(week).or_default().push(r);
            undo.weekly.push(week);
        }
        for (link, delta) in stage.tallies {
            let t = self.tallies.entry(link).or_default();
            t.weight += delta.weight;
            t.count += delta.count;
            t.weekly_weight += delta.weekly_weight;
            t.weekly_count += delta.weekly_count;
            undo.tallies.push((link, delta));
        }
        for (key, link) in stage.links {
            self.links.entry(key).or_default().push(link);
            self.link_count += 1;
            undo.links.push(key);
        }
        for slot in stage.justified {
            // The height is set by `set_heights` once the block's height is known.
            self.justified.insert(slot, 0);
            undo.justified.push(slot);
        }
        if let Some(f) = stage.final_slot {
            self.final_slot = Some(self.final_slot.map_or(f, |old| old.max(f)));
        }
        for k in stage.ejected {
            self.ejected.insert(k, 0);
            undo.ejected.push(k);
        }
        for v in stage.voted {
            if self.voted.insert(v) {
                undo.voted.push(v);
            }
        }
        for (k, pk) in stage.voter_keys {
            if let std::collections::btree_map::Entry::Vacant(e) = self.voter_keys.entry(k) {
                e.insert(pk);
                undo.voter_keys.push(k);
            }
        }
        for c in stage.claimed {
            if self.claimed.insert(c) {
                undo.claimed.push(c);
            }
        }
        undo
    }

    /// Key periods in `periods` with a counted vote of `key`: for a bond of `denomination`,
    /// or for any bond.
    fn voted_in(&self, periods: std::ops::Range<u64>, key: &Digest64, denomination: Option<u64>) -> u64 {
        let mut seen = None;
        let mut n = 0;
        for (q, k, d) in self.voted.range((periods.start, [0; 64], 0)..(periods.end, [0; 64], 0)) {
            if k == key && denomination.is_none_or(|x| x == *d) && seen != Some(*q) {
                seen = Some(*q);
                n += 1;
            }
        }
        n
    }

    pub(crate) fn set_heights(&mut self, undo: &FinalityUndo, height: u64) {
        for s in &undo.justified {
            self.justified.insert(*s, height);
        }
        for k in &undo.ejected {
            self.ejected.insert(*k, height);
        }
    }

    pub(crate) fn revert(&mut self, undo: FinalityUndo) {
        for epoch in undo.registrations.into_iter().rev() {
            if let Some(list) = self.registrations.get_mut(&epoch) {
                list.pop();
                if list.is_empty() {
                    self.registrations.remove(&epoch);
                }
            }
        }
        for week in undo.weekly.into_iter().rev() {
            if let Some(list) = self.weekly.get_mut(&week) {
                list.pop();
                if list.is_empty() {
                    self.weekly.remove(&week);
                }
            }
        }
        for (link, delta) in undo.tallies {
            if let Some(t) = self.tallies.get_mut(&link) {
                t.weight -= delta.weight;
                t.count -= delta.count;
                t.weekly_weight -= delta.weekly_weight;
                t.weekly_count -= delta.weekly_count;
                if t.is_empty() {
                    self.tallies.remove(&link);
                }
            }
        }
        for key in undo.links.into_iter().rev() {
            if let Some(list) = self.links.get_mut(&key) {
                list.pop();
                self.link_count -= 1;
                if list.is_empty() {
                    self.links.remove(&key);
                }
            }
        }
        for s in undo.justified {
            self.justified.remove(&s);
        }
        self.final_slot = undo.final_slot;
        for k in undo.ejected {
            self.ejected.remove(&k);
        }
        for v in undo.voted {
            self.voted.remove(&v);
        }
        for k in undo.voter_keys {
            self.voter_keys.remove(&k);
        }
        for c in undo.claimed {
            self.claimed.remove(&c);
        }
    }

    /// Drop registrations and per-key links of periods below `period` (they can no longer be
    /// voted), the tallies of links whose target slot is below `slot`, and the counted votes
    /// of periods below `voted_period` with the claims of epochs below `claim_epoch` (no claim
    /// can name them any more).
    pub(crate) fn prune_below(&mut self, period: u64, week: u64, slot: u64, voted_period: u64, claim_epoch: u64) {
        self.registrations = self.registrations.split_off(&period);
        self.weekly = self.weekly.split_off(&week);
        self.links.retain(|(p, _), _| *p >= period);
        self.tallies.retain(|(_, t), _| *t >= slot);
        self.voted = self.voted.split_off(&(voted_period, [0; 64], 0));
        self.claimed = self.claimed.split_off(&(claim_epoch, [0; 64]));
        let live: HashSet<Digest64> = self.voted.iter().map(|(_, k, _)| *k).collect();
        self.voter_keys.retain(|k, _| live.contains(k));
    }

    /// Digest of the finality state (state digest v5). `weeks` are the weeks whose weekly keys
    /// it covers (none before weekly keys start, so the digest stays as it was); `duty` is the
    /// first (key period, claim epoch) of the counted votes and claims it covers, once claims
    /// are duty-weighted (before that the digest is the one of a chain without them).
    fn digest(&self, period: u64, lead: u64, weeks: std::ops::RangeInclusive<u64>, duty: Option<(u64, u64)>) -> Digest64 {
        let mut h = Sha3_512::new();
        h.update(b"z0.ledger.finality-state.v1");
        for (s, height) in &self.justified {
            h.update(s.to_be_bytes());
            h.update(height.to_be_bytes());
        }
        h.update([0xFF]);
        h.update(self.final_slot.unwrap_or(u64::MAX).to_be_bytes());
        for ((s, t), tally) in &self.tallies {
            for v in [*s, *t, tally.weight, tally.count] {
                h.update(v.to_be_bytes());
            }
            if tally.weekly_count != 0 {
                h.update(tally.weekly_weight.to_be_bytes());
                h.update(tally.weekly_count.to_be_bytes());
            }
        }
        h.update([0xFF]);
        h.update(self.link_count.to_be_bytes());
        for (k, height) in &self.ejected {
            h.update(k);
            h.update(height.to_be_bytes());
        }
        h.update([0xFF]);
        for q in period.saturating_sub(1)..=period + lead {
            h.update(q.to_be_bytes());
            for r in self.registrations.get(&q).map(Vec::as_slice).unwrap_or(&[]) {
                h.update(r.key_id);
                h.update(r.denomination.to_be_bytes());
                h.update(r.vote_nullifier);
            }
            h.update([0xFF]);
        }
        for w in weeks {
            h.update(b"week");
            h.update(w.to_be_bytes());
            for r in self.weekly.get(&w).map(Vec::as_slice).unwrap_or(&[]) {
                h.update(r.key_id);
                h.update(r.denomination.to_be_bytes());
                h.update(r.vote_nullifier);
            }
            h.update([0xFF]);
        }
        if let Some((from_period, from_epoch)) = duty {
            h.update(b"voted");
            for (q, k, d) in self.voted.range((from_period, [0; 64], 0)..) {
                h.update(q.to_be_bytes());
                h.update(k);
                h.update(d.to_be_bytes());
            }
            h.update([0xFF]);
            h.update(b"claimed");
            for (e, k) in self.claimed.range((from_epoch, [0; 64])..) {
                h.update(e.to_be_bytes());
                h.update(k);
            }
            h.update([0xFF]);
        }
        h.finalize().into()
    }
}

fn reject(r: VoteReject) -> StakeReject {
    StakeReject::Vote(r)
}

impl crate::Ledger {
    /// Turn on staking-checkpoint finality (S2a) with `params`. Only before the first block is
    /// stored: the rules are part of what a replay must reproduce.
    pub fn set_finality(&mut self, params: FinalityParams) -> Result<(), LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 {
            return Err(LedgerError::FinalityLocked);
        }
        params.validate_for(self.stake_epoch_blocks()).map_err(LedgerError::InvalidFinality)?;
        self.finality_params = Some(params);
        Ok(())
    }

    pub fn finality_params(&self) -> Option<&FinalityParams> {
        self.finality_params.as_ref()
    }

    /// Eject the session keys the bond of `secret` registered for the key period of `height`
    /// or a later one: a bond removed from staking stops voting at once. From the first week
    /// with weekly keys the bond's places stop voting instead ([`Self::removed_places`]).
    pub(crate) fn stage_eject_bond_keys(&self, height: u64, secret: &z0_stake::StakeSecret, stage: &mut StakeStage) {
        let Some(p) = self.finality_params() else { return };
        if p.places_at(height) {
            return;
        }
        let chain = self.params.chain_id;
        let current = p.period_of(height);
        let ours = |q: u64, r: &Registration| secret.vote_nullifier(&chain, r.epoch, &session_key_duty_id(q)) == r.vote_nullifier;
        let mut ids: Vec<Digest64> =
            self.fin.registrations.range(current..).flat_map(|(q, list)| list.iter().filter(move |r| ours(*q, r)).map(|r| r.key_id)).collect();
        ids.extend(stage.finality.registrations.iter().filter(|(q, r)| *q >= current && ours(*q, r)).map(|(_, r)| r.key_id));
        for id in ids {
            if !self.fin.ejected.contains_key(&id) && !stage.finality.ejected.contains(&id) {
                stage.finality.ejected.push(id);
            }
        }
    }

    /// Whether the finality rules apply to the tip (the state digest is then v5).
    pub fn finality_active(&self) -> bool {
        self.finality_params.as_ref().is_some_and(|p| self.tip_height() >= p.activation_height)
    }

    /// Checkpoint id of slot `slot >= 1` on the active branch, once its block `slot*N` exists.
    pub fn slot_checkpoint_id(&self, slot: u64) -> Option<Digest64> {
        let p = self.finality_params.as_ref()?;
        if slot == 0 {
            return None;
        }
        let block = self.block_at(p.slot_height(slot)?)?;
        let previous = self.block_at((slot - 1) * p.checkpoint_interval)?;
        Some(crate::stake::checkpoint_id(&self.params.chain_id, slot, &block, &previous))
    }

    fn slot_justified(&self, slot: u64, stage: &FinalityStage) -> bool {
        let Some(p) = &self.finality_params else { return false };
        slot == p.root_slot() || self.fin.justified.contains_key(&slot) || stage.justified.contains(&slot)
    }

    /// Highest justified slot on the active branch (the root once the tip reaches it).
    pub fn justified_slot(&self) -> Option<u64> {
        let p = self.finality_params.as_ref()?;
        if self.tip_height() < p.activation_height {
            return None;
        }
        Some(self.fin.justified.keys().next_back().copied().unwrap_or(0).max(p.root_slot()))
    }

    /// Justified slots of the active branch with the height of the block that justified each
    /// (the root is not listed).
    pub fn justified_slots(&self) -> Vec<(u64, u64)> {
        self.fin.justified.iter().map(|(s, h)| (*s, *h)).collect()
    }

    /// As [`Self::justified_slots`], only the slots above `slot`.
    pub fn justified_slots_above(&self, slot: u64) -> Vec<(u64, u64)> {
        self.fin.justified.range(slot.saturating_add(1)..).map(|(s, h)| (*s, *h)).collect()
    }

    /// The latest final checkpoint slot on the active branch.
    pub fn final_slot(&self) -> Option<u64> {
        self.fin.final_slot
    }

    /// Height of the latest final checkpoint on the active branch (`F_ckpt`).
    pub fn checkpoint_final_height(&self) -> Option<u64> {
        let p = self.finality_params.as_ref()?;
        p.slot_height(self.fin.final_slot?)
    }

    /// The week whose weekly keys vote in key period `period`, if it has them.
    fn voting_week(&self, period: u64) -> Option<u64> {
        let p = self.finality_params.as_ref()?;
        let l = self.stake_epoch_blocks();
        let week = p.week_of_period(period, l);
        p.weekly_week(week, l).then_some(week)
    }

    fn period_voters(&self, period: u64) -> Vec<(&Registration, bool)> {
        let l = self.stake_epoch_blocks();
        let week = self.voting_week(period).and_then(|w| Some((w, self.finality_params.as_ref()?.weekly_active_below(period, l))));
        let by_size = self.finality_params.as_ref().is_some_and(|p| p.places_at(period.saturating_mul(p.key_period_blocks)));
        self.fin.voters(period, week, by_size)
    }

    /// Vote nullifiers of the places of `period` whose bond was removed from staking, in a
    /// block at `height` from the first week with weekly keys on. Such a place votes no more; the key
    /// registered there keeps every other place it has.
    fn removed_places(&self, height: u64, period: u64, voters: &[(&Registration, bool)], staged: &[crate::stake::SlashRecord]) -> HashSet<Digest64> {
        let mut out = HashSet::new();
        let Some(p) = self.finality_params() else { return out };
        if !p.places_at(height) || (self.stake.slashes.is_empty() && staged.is_empty()) {
            return out;
        }
        let chain = self.params.chain_id;
        let week = self.voting_week(period);
        let duties: BTreeSet<(u64, bool)> = voters.iter().map(|(r, weekly)| (r.epoch, *weekly)).collect();
        for s in self.stake.slashes.iter().chain(staged) {
            for (epoch, weekly) in &duties {
                let duty = match (weekly, week) {
                    (false, _) => session_key_duty_id(period),
                    (true, Some(w)) => z0_stake::week_key_duty_id(w),
                    (true, None) => continue,
                };
                out.extend(s.vote_nullifier(&chain, *epoch, &duty));
            }
        }
        out
    }

    /// The voters of key period `period` on the active branch, with their indices: the period's
    /// own keys, then the weekly keys of its week.
    pub fn vote_keys(&self, period: u64) -> Vec<VoteKey> {
        let voters = self.period_voters(period);
        let removed = self.removed_places(self.tip_height(), period, &voters, &[]);
        voters
            .into_iter()
            .enumerate()
            .map(|(i, (r, weekly))| VoteKey {
                index: i as u32,
                key_id: r.key_id,
                public_key: r.public_key.clone(),
                denomination: r.denomination,
                height: r.height,
                ejected: self.fin.ejected.contains_key(&r.key_id) || removed.contains(&r.vote_nullifier),
                weekly,
            })
            .collect()
    }

    /// Weekly keys registered for week `week` on the active branch (repeated keys once).
    pub fn weekly_key_count(&self, week: u64) -> usize {
        distinct(self.fin.weekly.get(&week).into_iter().flatten(), true).count()
    }

    /// The weekly registration with vote nullifier `n` on the active branch, with its week.
    pub fn weekly_registration(&self, n: &Digest64) -> Option<(u64, &Registration)> {
        self.fin.weekly.iter().find_map(|(w, list)| list.iter().find(|r| r.vote_nullifier == *n).map(|r| (*w, r)))
    }

    /// Quorum denominator of the weekly keys of key period `period`: `W_elig` of their
    /// registration epoch. 0 when the period has no weekly keys.
    pub fn weekly_denominator(&self, period: u64) -> u64 {
        let Some(p) = self.finality_params.as_ref() else { return 0 };
        self.voting_week(period).and_then(|w| p.week_registration_epoch(w)).map_or(0, |e| self.eligible_weight(e))
    }

    /// Quorum denominator of key period `period`: `W_elig` of its registration epoch, whose
    /// snapshot holds every voter of the period. Never the registered weight.
    pub fn vote_denominator(&self, period: u64) -> u64 {
        let Some(p) = self.finality_params.as_ref() else { return 0 };
        p.registration_epoch_for(period, self.stake_epoch_blocks()).map_or(0, |e| self.eligible_weight(e))
    }

    /// Whether the stake behind key period `period` reaches the stake floor: `den * W_elig >=
    /// num * issued`, issued through the first block of the period's registration epoch on
    /// this branch, and at least `stake_floor_bonds` eligible bonds there. Below it votes still
    /// count but justify nothing: a quorum of a stake that is small against the supply says
    /// little. This is what starts checkpoints on main, not a height.
    pub fn stake_floor_met(&self, period: u64) -> bool {
        let Some(p) = self.finality_params.as_ref() else { return false };
        p.registration_epoch_for(period, self.stake_epoch_blocks()).is_some_and(|e| self.stake_floor_met_at(e))
    }

    /// [`Self::stake_floor_met`] for the weekly keys of key period `period`.
    pub fn weekly_stake_floor_met(&self, period: u64) -> bool {
        let Some(p) = self.finality_params.as_ref() else { return false };
        self.voting_week(period).and_then(|w| p.week_registration_epoch(w)).is_some_and(|e| self.stake_floor_met_at(e))
    }

    fn stake_floor_met_at(&self, epoch: u64) -> bool {
        let Some(p) = self.finality_params.as_ref() else { return false };
        if p.stake_floor_numerator == 0 && p.stake_floor_bonds == 0 {
            return true;
        }
        let blocks = self.stake_epoch_blocks();
        if self.eligible_bonds(epoch) < p.stake_floor_bonds {
            return false;
        }
        if p.stake_floor_numerator == 0 {
            return true;
        }
        let Some(issued) = epoch.checked_mul(blocks).and_then(|h| self.issued_at(h)) else { return false };
        u128::from(p.stake_floor_denominator) * u128::from(self.eligible_weight(epoch)) >= u128::from(p.stake_floor_numerator) * u128::from(issued)
    }

    /// The key period of a registration with duty `duty` in a block at `height` (parent = tip).
    pub(crate) fn session_registration_period(&self, duty: &[u8; 32], height: u64) -> Option<u64> {
        self.finality_params.as_ref()?.registration_period(duty, height, self.stake_epoch_blocks())
    }

    /// The key period of a carried registration (evidence, maybe of another branch): one its
    /// epoch registers for.
    pub(crate) fn carried_registration_period(&self, s: &AttestationStatement) -> Option<u64> {
        let p = self.finality_params.as_ref()?;
        let k = p.key_period_blocks;
        let l = self.stake_epoch_blocks();
        let first = s.epoch.checked_mul(l)? / k + 1;
        let last = (s.epoch + 1).checked_mul(l)?.checked_sub(1)? / k + p.registration_lead();
        (first..=last).find(|q| p.registration_epoch_for(*q, l) == Some(s.epoch) && z0_stake::session_key_duty_id(*q) == s.duty_id)
    }

    pub(crate) fn session_nullifier_used(&self, period: u64, n: &Digest64) -> bool {
        self.fin.registrations.get(&period).is_some_and(|l| l.iter().any(|r| r.vote_nullifier == *n))
    }

    /// The week a weekly registration with duty `duty` in a block at `height` is for.
    pub(crate) fn weekly_registration_week(&self, duty: &[u8; 32], height: u64) -> Option<u64> {
        self.finality_params.as_ref()?.weekly_registration_week(duty, height, self.stake_epoch_blocks())
    }

    pub(crate) fn week_nullifier_used(&self, week: u64, n: &Digest64) -> bool {
        self.fin.weekly.get(&week).is_some_and(|l| l.iter().any(|r| r.vote_nullifier == *n))
    }

    /// The week of a carried weekly registration: the one its epoch and duty register for.
    pub(crate) fn carried_registration_week(&self, s: &AttestationStatement) -> Option<u64> {
        let p = self.finality_params.as_ref()?;
        let week = s.epoch / WEEK_EPOCHS + 1;
        (p.week_registration_epoch(week) == Some(s.epoch) && p.weekly_week(week, self.stake_epoch_blocks()) && z0_stake::week_key_duty_id(week) == s.duty_id)
            .then_some(week)
    }

    /// The registration with vote nullifier `n` on this branch, as a vote record (kind 4
    /// evidence in a block at `height`: two registrations of one bond and period for different
    /// checkpoints). Only periods every node still holds count (`retained_period`).
    pub(crate) fn session_registration_record(&self, height: u64, n: &Digest64, stage: &StakeStage) -> Option<VoteRecord> {
        let r = self
            .fin
            .registrations
            .range(self.retained_period(height)..)
            .flat_map(|(_, list)| list)
            .chain(self.fin.weekly.range(self.retained_week(height)..).flat_map(|(_, list)| list))
            .chain(stage.finality.registrations.iter().map(|(_, r)| r))
            .chain(stage.finality.weekly.iter().map(|(_, r)| r))
            .find(|r| r.vote_nullifier == *n)?;
        Some(VoteRecord { epoch: r.epoch, denomination: r.denomination, checkpoint_id: [0; 64], claim_amount: 0, claim_commitment: [0; 64], height: r.height })
    }

    /// Lowest key period whose registrations and links a block at `height` may look up on its
    /// branch. `finalize(F)` prunes periods below `prune_period(F)` on this node only, and F is at
    /// most the parent `height - 1` of any block a node can still connect, so with this bound
    /// (the same formula at the parent) a lookup never depends on how far a node finalized.
    /// Older registrations are proven by the carried registration proof, as from another branch.
    pub(crate) fn retained_period(&self, height: u64) -> u64 {
        self.prune_period(height.saturating_sub(1))
    }

    /// The lowest week still holding a key of a period at or above [`Self::retained_period`].
    pub(crate) fn retained_week(&self, height: u64) -> u64 {
        self.prune_week(self.retained_period(height))
    }

    fn prune_week(&self, period: u64) -> u64 {
        match self.finality_params.as_ref() {
            Some(p) => p.week_of_period(period, self.stake_epoch_blocks()),
            None => 0,
        }
    }

    fn prune_period(&self, finalized: u64) -> u64 {
        match self.finality_params.as_ref() {
            Some(p) => p.period_of(finalized.saturating_sub(p.vote_window)).saturating_sub(1),
            None => 0,
        }
    }

    /// Bound the finality state after `finalize(height)`. A tally of `s -> t` takes votes only in
    /// blocks up to `t*N + V`, and every block this node can still connect is above `height`,
    /// so tallies with `t*N + V <= height` are never read or reverted again. The justified and
    /// final slots, the link count and the ejected keys stay.
    pub(crate) fn prune_finality(&mut self, height: u64) {
        if let Some(p) = self.finality_params {
            let below = self.prune_period(height);
            let slot = (height.saturating_sub(p.vote_window) / p.checkpoint_interval).saturating_add(1);
            let week = self.prune_week(below);
            // A claim for epoch E names votes of E - 1 while the window of B_{E-1} is open
            let keep = self.stake_epoch_of(height).saturating_sub(z0_core::LONG_CLAIM_WINDOW_EPOCHS + 2);
            self.fin.prune_below(below, week, slot, keep * (self.stake_epoch_blocks() / p.key_period_blocks), keep);
        }
    }

    /// Votes counted for the link `source -> target` on the active branch.
    pub fn link_tally(&self, source_slot: u64, target_slot: u64) -> LinkTally {
        self.fin.tallies.get(&(source_slot, target_slot)).copied().unwrap_or_default()
    }

    /// Every counted link with its tally, ascending by (source, target).
    pub fn link_tallies(&self) -> Vec<((u64, u64), LinkTally)> {
        self.fin.tallies.iter().map(|(k, v)| (*k, *v)).collect()
    }

    /// The links key `index` of `period` has counted on the active branch.
    pub fn key_links(&self, period: u64, index: u32) -> Vec<(u64, u64)> {
        self.fin.links.get(&(period, index)).cloned().unwrap_or_default()
    }

    pub fn is_ejected(&self, key_id: &Digest64) -> bool {
        self.fin.ejected.contains_key(key_id)
    }

    pub fn ejected_keys(&self) -> Vec<(Digest64, u64)> {
        self.fin.ejected.iter().map(|(k, h)| (*k, *h)).collect()
    }

    /// The link an honest voter signs now (design section 2.3) for a vote in the next block: from the
    /// highest justified checkpoint J to the newest checkpoint `C_t` (t > J) whose votes the next
    /// block may carry. `None` when there is none.
    pub fn vote_target(&self) -> Option<VoteLink> {
        let p = self.finality_params.as_ref()?;
        let next = self.tip_height() + 1;
        if !p.active_at(next) {
            return None;
        }
        let j = self.justified_slot()?;
        let latest = p.slot_of(next.checked_sub(p.vote_delay)?);
        let t = (j + 1..=latest).rev().find(|t| {
            let th = t * p.checkpoint_interval;
            th < next && next <= th + p.vote_window
        })?;
        let th = p.slot_height(t)?;
        Some(VoteLink {
            sig_suite: SIG_SUITE_ML_DSA_87,
            period: p.period_of(th),
            source_slot: j,
            source_id: self.slot_checkpoint_id(j)?,
            target_slot: t,
            target_id: self.slot_checkpoint_id(t)?,
        })
    }

    /// Pool admission of a vote batch for the next block: every entry must verify and add new
    /// weight (no skipped entry). Returns the weight it would add. Changes nothing.
    pub fn check_vote(&self, batch: &VoteBatch) -> Result<u64, VoteReject> {
        let height = self.tip_height() + 1;
        let mut stage = StakeStage::new(self.epoch_supply());
        let tx = batch.to_tx();
        match self.stage_vote_batch(height, &tx, &mut stage, true) {
            Ok(s) => Ok(s.denomination),
            Err(StakeReject::Vote(r)) => Err(r),
            Err(_) => Err(VoteReject::BadEncoding),
        }
    }

    /// Whether the side branch ending at `id` (back to the active chain) carries a vote batch.
    pub fn branch_carries_votes(&self, id: &BlockId) -> bool {
        let mut cursor = *id;
        loop {
            let Some(b) = self.blocks.get(&cursor) else { return false };
            if self.block_at(b.height) == Some(cursor) {
                return false;
            }
            if b.votes {
                return true;
            }
            cursor = b.parent;
        }
    }

    /// Digest of the finality state for state digest v5.
    pub(crate) fn finality_digest(&self) -> Option<Digest64> {
        let p = self.finality_params.as_ref()?;
        if self.tip_height() < p.activation_height {
            return None;
        }
        let tip = self.tip_height();
        let period = p.period_of(tip);
        let l = self.stake_epoch_blocks();
        // The weeks of the periods hashed above plus the next one, once weekly registrations
        // may exist: before that the digest is the one of a chain without weekly keys.
        let (first, last) = (p.week_of_period(period.saturating_sub(1), l), p.week_of_period(period + p.registration_lead(), l) + 1);
        let weekly = p.weekly_started(tip, l) && p.weekly_week(last, l);
        let from = if weekly { first.max(p.week_of(p.weekly_from.unwrap_or(0), l)) } else { last + 1 };
        let weeks = from..=last;
        // Counted votes and claims of the epochs a claim may still reach, once claims are
        // duty-weighted (everything kept by `prune_finality` and more).
        let duty = self.emission().duty_weighted_claims_from.filter(|h| tip >= *h).map(|_| {
            let e = self.stake_epoch_of(tip).saturating_sub(z0_core::LONG_CLAIM_WINDOW_EPOCHS + 1);
            (e * (l / p.key_period_blocks), e)
        });
        Some(crate::hash(b"z0.ledger.finality-digest.v1", &[&p.encode_at(tip, l), &self.fin.digest(period, p.registration_lead(), weeks, duty)]))
    }

    /// Key periods per staking epoch (`L / K`); 0 without finality.
    pub fn vote_periods(&self) -> u64 {
        self.finality_params.as_ref().map_or(0, |p| self.stake_epoch_blocks() / p.key_period_blocks)
    }

    /// Whether claims for staking epoch `epoch` are weighted by voting duty
    /// (`EmissionParams::duty_weighted_claims_from`).
    pub fn duty_weighted(&self, epoch: u64) -> bool {
        self.emission().duty_weighted(epoch)
    }

    /// Whether votes in blocks at `height` count towards claims: from the epoch before the
    /// first duty-weighted one.
    fn counts_votes(&self, height: u64) -> bool {
        self.emission().duty_weighted_from_epoch().is_some_and(|e| self.stake_epoch_of(height) + 1 >= e)
    }

    /// The key periods of staking epoch `epoch` in which the voting key `key` cast a counted
    /// vote on the active branch (only once votes count towards claims).
    pub fn voted_periods(&self, epoch: u64, key: &Digest64) -> u64 {
        self.voted_periods_of(epoch, key, None)
    }

    /// [`voted_periods`](Self::voted_periods) counting only the votes `key` cast for a bond of
    /// `denomination`: what a claim of such a bond is measured by.
    pub fn voted_periods_for(&self, epoch: u64, key: &Digest64, denomination: u64) -> u64 {
        self.voted_periods_of(epoch, key, Some(denomination))
    }

    fn voted_periods_of(&self, epoch: u64, key: &Digest64, denomination: Option<u64>) -> u64 {
        let per = self.vote_periods();
        // an epoch whose periods do not fit a u64 has none
        match (epoch.checked_mul(per), epoch.checked_add(1).and_then(|next| next.checked_mul(per))) {
            (Some(first), Some(end)) if per != 0 => self.fin.voted_in(first..end, key, denomination),
            _ => 0,
        }
    }

    /// The public key of a voting key with a counted vote since votes count towards claims.
    pub fn voter_key(&self, key: &Digest64) -> Option<&[u8]> {
        self.fin.voter_keys.get(key).map(Vec::as_slice)
    }

    /// The voting key `key` with a counted vote, on the chain or in the block being staged.
    pub(crate) fn staged_voter_key<'a>(&'a self, stage: &'a FinalityStage, key: &Digest64) -> Option<&'a [u8]> {
        self.fin.voter_keys.get(key).or_else(|| stage.voter_keys.iter().find(|(k, _)| k == key).map(|(_, v)| v)).map(Vec::as_slice)
    }

    /// Whether `key` already backs an accepted claim for `epoch`.
    pub fn key_claimed(&self, epoch: u64, key: &Digest64) -> bool {
        self.fin.claimed.contains(&(epoch, *key))
    }

    fn sig_verified(&self, key: &Registration, link: &VoteLink, signature: &[u8]) -> bool {
        let chain = self.params.chain_id;
        let fact = crate::hash(SIG_FACT_DOMAIN, &[&key.key_id, &link.message(&chain), &Sha3_512::digest(signature)]);
        if self.stake_facts.lock().map(|mut f| f.contains(&fact)).unwrap_or(false) {
            return true;
        }
        if !verify_vote(&key.public_key, &chain, link, signature) {
            return false;
        }
        if let Ok(mut f) = self.stake_facts.lock() {
            f.insert(fact);
        }
        true
    }

    fn check_link(&self, height: u64, link: &VoteLink, stage: &FinalityStage) -> Result<(), VoteReject> {
        let p = self.finality_params.as_ref().ok_or(VoteReject::NotActive)?;
        if link.sig_suite != SIG_SUITE_ML_DSA_87 {
            return Err(VoteReject::UnknownSigSuite);
        }
        if link.source_slot >= link.target_slot || link.source_slot < p.root_slot() {
            return Err(VoteReject::BadLink);
        }
        let th = p.slot_height(link.target_slot).ok_or(VoteReject::BadLink)?;
        if link.period != p.period_of(th) {
            return Err(VoteReject::WrongPeriod);
        }
        if th >= height || height < th.saturating_add(p.vote_delay) || height > th.saturating_add(p.vote_window) {
            return Err(VoteReject::OutsideWindow);
        }
        if self.slot_checkpoint_id(link.source_slot) != Some(link.source_id) || self.slot_checkpoint_id(link.target_slot) != Some(link.target_id) {
            return Err(VoteReject::WrongCheckpoint);
        }
        if !self.slot_justified(link.source_slot, stage) {
            return Err(VoteReject::SourceNotJustified);
        }
        Ok(())
    }

    /// Stage a kind 5 vote batch of a block at `height` (parent = tip). `strict` (pools):
    /// skipped entries are errors.
    pub(crate) fn stage_vote_batch(&self, height: u64, tx: &StakeTx, stage: &mut StakeStage, strict: bool) -> Result<StakeSummary, StakeReject> {
        let p = *self.finality_params.as_ref().filter(|p| p.active_at(height)).ok_or(reject(VoteReject::NotActive))?;
        if tx.reference_height != 0 || !tx.proof.is_empty() {
            return Err(reject(VoteReject::BadLink));
        }
        let batch = VoteBatch::from_bytes(&tx.statement).ok_or(reject(VoteReject::BadEncoding))?;
        let fs = &mut stage.finality;
        fs.batches += 1;
        fs.vote_bytes += tx.statement.len();
        if fs.batches > MAX_BLOCK_VOTE_BATCHES || fs.vote_bytes > MAX_BLOCK_VOTE_BYTES {
            return Err(reject(VoteReject::BlockLimit));
        }
        let link = batch.link;
        self.check_link(height, &link, &stage.finality).map_err(reject)?;
        let voters = self.period_voters(link.period);
        let removed = self.removed_places(height, link.period, &voters, &stage.slashes);
        let (total, weekly_total) = (self.vote_denominator(link.period), self.weekly_denominator(link.period));
        let key = (link.source_slot, link.target_slot);
        let mut added = LinkTally::default();
        let mut new_links: Vec<((u64, u32), (u64, u64))> = vec![];
        let counting = self.counts_votes(height);
        let mut new_voted: Vec<Voted> = vec![];
        let mut new_keys: Vec<(Digest64, Vec<u8>)> = vec![];
        for (index, signature) in &batch.entries {
            let (r, weekly) = *voters.get(*index as usize).ok_or(reject(VoteReject::UnknownKey))?;
            if self.fin.ejected.contains_key(&r.key_id) || stage.finality.ejected.contains(&r.key_id) || removed.contains(&r.vote_nullifier) {
                if strict {
                    return Err(reject(VoteReject::KeyEjected));
                }
                continue;
            }
            let k = (link.period, *index);
            let own = self.fin.links.get(&k).into_iter().flatten().copied().chain(stage.finality.links.iter().filter(|(x, _)| *x == k).map(|(_, l)| *l));
            let mut counted = false;
            for l in own {
                if l == key {
                    counted = true;
                    continue;
                }
                match slot_offence(l, key) {
                    Some(Offence::Double) => return Err(reject(VoteReject::DoubleVote)),
                    Some(Offence::Surround) => return Err(reject(VoteReject::SurroundVote)),
                    None => {}
                }
            }
            if !self.sig_verified(r, &link, signature) {
                return Err(reject(VoteReject::BadSignature));
            }
            if counted {
                if strict {
                    return Err(reject(VoteReject::AlreadyCounted));
                }
                continue;
            }
            if weekly {
                added.weekly_weight = added.weekly_weight.checked_add(r.denomination).ok_or(reject(VoteReject::BlockLimit))?;
                added.weekly_count += 1;
            } else {
                added.weight = added.weight.checked_add(r.denomination).ok_or(reject(VoteReject::BlockLimit))?;
                added.count += 1;
            }
            new_links.push((k, key));
            // the key's first counted vote of the period counts towards its bond's next claim
            let entry = (link.period, r.key_id, r.denomination);
            if counting && !self.fin.voted.contains(&entry) && !stage.finality.voted.contains(&entry) && !new_voted.contains(&entry) {
                new_voted.push(entry);
                if !self.fin.voter_keys.contains_key(&r.key_id) && !stage.finality.voter_keys.iter().chain(&new_keys).any(|(x, _)| *x == r.key_id) {
                    new_keys.push((r.key_id, r.public_key.clone()));
                }
            }
        }
        let fs = &mut stage.finality;
        if !added.is_empty() {
            let before = self.link_tally(key.0, key.1);
            let staged = fs.tallies.get(&key).copied().unwrap_or_default();
            let prior = (before.weight + staged.weight, before.weekly_weight + staged.weekly_weight);
            let after = (
                prior.0.checked_add(added.weight).ok_or(reject(VoteReject::BlockLimit))?,
                prior.1.checked_add(added.weekly_weight).ok_or(reject(VoteReject::BlockLimit))?,
            );
            let entry = fs.tallies.entry(key).or_default();
            entry.weight += added.weight;
            entry.count += added.count;
            entry.weekly_weight += added.weekly_weight;
            entry.weekly_count += added.weekly_count;
            fs.links.extend(new_links);
            fs.voted.extend(new_voted);
            fs.voter_keys.extend(new_keys);
            // Either tally alone; a bond may hold a key in both, so they are never added.
            let reached = |w: (u64, u64)| {
                (p.is_quorum(w.0, total) && self.stake_floor_met(link.period)) || (p.is_quorum(w.1, weekly_total) && self.weekly_stake_floor_met(link.period))
            };
            if !reached(prior) && reached(after) {
                let justified = key.1 == p.root_slot() || self.fin.justified.contains_key(&key.1) || fs.justified.contains(&key.1);
                if !justified {
                    fs.justified.push(key.1);
                }
                if key.1 == key.0 + 1 {
                    let f = self.fin.final_slot.into_iter().chain(fs.final_slot).max();
                    fs.final_slot = Some(f.map_or(key.0, |f| f.max(key.0)));
                }
            }
        }
        Ok(StakeSummary {
            kind: tx.kind,
            nullifiers: vec![],
            vote_nullifier: None,
            exit_tag: None,
            bond_commitment: None,
            epoch: Some(link.period),
            denomination: added.weight + added.weekly_weight,
            claim_amount: 0,
            fee: 0,
        })
    }

    /// Stage a kind 6 vote evidence transaction of a block at `height`.
    pub(crate) fn stage_vote_evidence(&self, height: u64, tx: &StakeTx, stage: &mut StakeStage) -> Result<StakeSummary, StakeReject> {
        let p = *self.finality_params.as_ref().filter(|p| height >= p.activation_height).ok_or(reject(VoteReject::NotActive))?;
        if tx.reference_height != 0 {
            return Err(reject(VoteReject::BadLink));
        }
        let ev = VoteEvidence::from_bytes(&tx.statement).ok_or(reject(VoteReject::BadEncoding))?;
        stage.finality.evidence += 1;
        if stage.finality.evidence > MAX_BLOCK_VOTE_EVIDENCE {
            return Err(reject(VoteReject::BlockLimit));
        }
        let (a, b) = (&ev.first, &ev.second);
        let paired = ev.second_registration.is_some();
        // A weekly key signs in every period of its week: its two links may be of two periods.
        let l = self.stake_epoch_blocks();
        let weekly = !paired && AttestationStatement::from_bytes(&ev.registration).is_ok_and(|r| r.duty_id == z0_stake::week_key_duty_id(p.week_of_period(a.0.period, l)));
        let is_offence = if paired {
            cross_period_surround(&a.0, &b.0)
        } else if weekly {
            p.week_of_period(a.0.period, l) == p.week_of_period(b.0.period, l) && week_offence(&a.0, &b.0)
        } else {
            offence(&a.0, &b.0).is_some()
        };
        if !is_offence {
            return Err(reject(VoteReject::NotAnOffence));
        }
        let (first_period, period) = (a.0.period.min(b.0.period), a.0.period.max(b.0.period));
        if period > p.period_of(height) {
            return Err(reject(VoteReject::NotAnOffence));
        }
        let period_epoch = self.stake_epoch_of(period.saturating_mul(p.key_period_blocks));
        if self.stake_epoch_of(height) > period_epoch.saturating_add(EVIDENCE_EPOCHS) {
            return Err(reject(VoteReject::EvidenceExpired));
        }
        let (keys, denomination) = match &ev.second_registration {
            None => {
                let (id, bond, d) = self.evidence_key(&p, height, &ev.registration, &tx.proof, tx.proof_suite, &[a, b])?;
                (vec![(id, bond)], d)
            }
            Some(second) => {
                let (pa, pb) = split_pair_proof(&tx.proof).ok_or(reject(VoteReject::BadEncoding))?;
                let (ia, ba, d) = self.evidence_key(&p, height, &ev.registration, pa, tx.proof_suite, &[a])?;
                let (ib, bb, _) = self.evidence_key(&p, height, second, pb, tx.proof_suite, &[b])?;
                // Two keys are one voter only when both registrations name the same bond.
                if ba.is_none() || ba != bb {
                    return Err(reject(VoteReject::NotAnOffence));
                }
                (vec![(ia, ba), (ib, bb)], d)
            }
        };
        let ejected = |id: &Digest64, stage: &StakeStage| self.fin.ejected.contains_key(id) || stage.finality.ejected.contains(id);
        if keys.iter().all(|(id, _)| ejected(id, stage)) {
            return Err(reject(VoteReject::AlreadyEjected));
        }
        let bond = keys[0].1;
        let mut ids: Vec<Digest64> = keys.iter().map(|(id, _)| *id).collect();
        if let Some(tag) = bond {
            ids.extend(self.bond_keys_from(&tag, first_period, stage));
        }
        for id in ids {
            if !ejected(&id, stage) {
                stage.finality.ejected.push(id);
            }
        }
        let forfeited = match bond {
            Some(tag) => self.stage_forfeit(height, &tag, denomination, period_epoch, stage),
            None => false,
        };
        Ok(StakeSummary {
            kind: tx.kind,
            nullifiers: vec![],
            vote_nullifier: Some(keys[0].0),
            exit_tag: bond.filter(|_| forfeited),
            bond_commitment: None,
            epoch: Some(period),
            denomination,
            claim_amount: 0,
            fee: 0,
        })
    }

    /// Check one registration of vote evidence and the links its key signed: returns the key
    /// id, the bond it names (with `bond_forfeit`) and its denomination.
    fn evidence_key(
        &self,
        p: &FinalityParams,
        height: u64,
        bytes: &[u8],
        proof: &[u8],
        suite: u16,
        signed: &[&(VoteLink, Vec<u8>)],
    ) -> Result<(Digest64, Option<Digest64>, u64), StakeReject> {
        let period = signed[0].0.period;
        let reg = AttestationStatement::from_bytes(bytes).map_err(|_| reject(VoteReject::BadRegistration))?;
        let l = self.stake_epoch_blocks();
        let week = p.week_of_period(period, l);
        let weekly = p.weekly_week(week, l) && reg.duty_id == z0_stake::week_key_duty_id(week);
        // a registration names no voting key
        if reg.voter.is_some() || reg.canonical_bytes().ok().as_deref() != Some(bytes) || !(weekly || reg.duty_id == z0_stake::session_key_duty_id(period)) {
            return Err(reject(VoteReject::BadRegistration));
        }
        let pk = &reg.session_public_key;
        let chain = self.params.chain_id;
        if !signed.iter().all(|(link, sig)| verify_vote(pk, &chain, link, sig)) {
            return Err(reject(VoteReject::BadSignature));
        }
        let id = key_id(pk);
        // With bond_forfeit the registration names its bond: the checkpoint id is the bond's
        // exit tag, pinned by the ended root the proof was made against.
        let bond = if p.bond_forfeit {
            if reg.ended_root.is_none() || reg.ended_root != z0_stake::pinned_ended_root(&chain, &reg.checkpoint_id) {
                return Err(reject(VoteReject::BadRegistration));
            }
            Some(reg.checkpoint_id)
        } else {
            None
        };
        // The registration is this branch's own (the same attestation), or its proof verifies
        // against the context its public fields describe (another branch, like kind 4). A
        // period below `retained_period` may already be pruned on some nodes, so it always needs
        // the proof.
        let same = |list: &Vec<Registration>| list.iter().any(|r| r.key_id == id && r.vote_nullifier == reg.vote_nullifier && r.bond == bond);
        let on_branch = period >= self.retained_period(height)
            && if weekly { self.fin.weekly.get(&week).is_some_and(same) } else { self.fin.registrations.get(&period).is_some_and(same) };
        if !on_branch || !proof.is_empty() {
            if proof.is_empty() {
                return Err(reject(VoteReject::BadRegistration));
            }
            // the carried registration proof is of the evidence transaction's stake suite
            self.verify_carried_attestation_suite(bytes, proof, &reg, suite, height)?;
        }
        Ok((id, bond, reg.denomination.atomic()))
    }

    /// Session keys the bond with exit tag `tag` registered on this branch (or earlier in the
    /// block) for period `from` or later.
    fn bond_keys_from(&self, tag: &Digest64, from: u64, stage: &StakeStage) -> Vec<Digest64> {
        let ours = |r: &Registration| r.bond.as_ref() == Some(tag);
        let mut ids: Vec<Digest64> = self.fin.registrations.range(from..).flat_map(|(_, list)| list).filter(|r| ours(r)).map(|r| r.key_id).collect();
        ids.extend(stage.finality.registrations.iter().filter(|(q, r)| *q >= from && ours(r)).map(|(_, r)| r.key_id));
        ids
    }
}
crate::snap_struct!(FinalityState { registrations, weekly, justified, final_slot, tallies, links, link_count, ejected, voted, voter_keys, claimed });
crate::snap_struct!(FinalityUndo { registrations, weekly, justified, final_slot, tallies, links, ejected , voted, voter_keys, claimed });
crate::snap_struct!(Registration { key_id, public_key, denomination, height, epoch, vote_nullifier, bond });
crate::snap_struct!(LinkTally { weight, count, weekly_weight, weekly_count });


#[cfg(test)]
mod tests {
    use super::*;

    fn registration(key: u8, denomination: u64, bond: u8) -> Registration {
        Registration { key_id: [key; 64], public_key: vec![key], denomination, height: 1, epoch: 1, vote_nullifier: [bond; 64], bond: None }
    }

    #[test]
    fn a_key_has_a_place_for_each_bond_size() {
        let mut state = FinalityState::default();
        state.registrations.insert(9, vec![registration(1, 100, 1), registration(1, 100, 2), registration(1, 1_000, 3), registration(2, 100, 4)]);
        state.weekly.insert(4, vec![registration(1, 1_000, 5), registration(1, 100, 6), registration(1, 100, 7)]);
        let places = |by_size| state.voters(9, Some((4, 2)), by_size).into_iter().map(|(r, weekly)| (r.vote_nullifier[0], weekly)).collect::<Vec<_>>();
        assert_eq!(places(false), [(1, false), (4, false), (5, true), (6, true)]);
        assert_eq!(places(true), [(1, false), (3, false), (4, false), (5, true), (6, true)]);
    }
}
