//! Note scanner: reward notes, spends of our notes, and received payment outputs.
//!
//! Every block's reward notes have public openings (`BlockBody::reward_openings`, same order as
//! `reward_outputs`). A note is ours when its opening's capability bytes equal our capability.
//! We record it only if the opening recomputes to the published commitment at the same index;
//! an opening that does not match (a lying node, a forged block) is ignored and counted.
//!
//! Payments (`getblocks {statements: true}`): every input nullifier is compared with the
//! nullifiers of our notes (known once the keys were unlocked: when we spend, or when
//! [`crate::receive`] runs), which marks the note spent and its pending send mined. Payment
//! outputs are encrypted to their recipient (ML-KEM envelope); finding ours needs the keys, so
//! the scanner only remembers the heights of blocks with payments (`undecrypted`) and
//! [`crate::receive`] trial-decrypts them when the wallet is unlocked.
//!
//! The scanner trusts the node for block validity and best-chain selection (node-backed
//! wallet). It tracks the ids of the last [`RETAINED_BLOCK_IDS`] blocks so a reorg reported by
//! the node rewinds notes above the fork point; a reorg deeper than that rescans from genesis.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256, Sha3_512};
use z0_ledger::issuance::{RewardOpening, RewardRole};
use z0_relation::PaymentStatement;

use crate::{is_mature_after, WalletError};

/// Block ids kept for reorg detection.
pub const RETAINED_BLOCK_IDS: usize = 1024;

/// A block as the scanner needs it (decoded from `getblocks`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanBlock {
    pub height: u64,
    pub id: [u8; 64],
    pub parent: [u8; 64],
    pub reward_outputs: Vec<[u8; 64]>,
    pub reward_openings: Vec<Vec<u8>>,
    /// Canonical payment statements in block order (empty if the node did not send them).
    pub payment_statements: Vec<Vec<u8>>,
    /// Stake transactions `(kind byte, canonical statement)` in block order (P6; empty if the
    /// node did not send them).
    pub stake_statements: Vec<(u8, Vec<u8>)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NoteRole {
    Miner,
    Development,
    Staking,
    /// A payment output to us (received, or our own change).
    Payment,
    /// Emission v2 founders' reward note (reward origin, matures like every reward).
    Founder,
    /// Emission v2 genesis premine note to the launch reserve (reward origin).
    #[serde(rename = "launch-reserve")]
    LaunchReserve,
}

impl From<RewardRole> for NoteRole {
    fn from(r: RewardRole) -> Self {
        match r {
            RewardRole::Miner => Self::Miner,
            RewardRole::Development => Self::Development,
            RewardRole::Staking => Self::Staking,
            RewardRole::Founder => Self::Founder,
            RewardRole::LaunchReserve => Self::LaunchReserve,
            // A claimed reward account: an ordinary note, like a payment to us.
            RewardRole::Claim => Self::Payment,
        }
    }
}

/// One of our notes. For reward notes serial and blinding are public (they travel in the
/// opening) and are kept because spending the note needs them. For payment notes (`role:
/// payment`) `opening` holds the decrypted note opening (hex), from which the note is rebuilt
/// with the keys when it is spent; serial and blinding are then empty.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    pub height: u64,
    /// Hex block id.
    pub block_id: String,
    /// Index of the note among the block's reward outputs, or (payment notes) the output index
    /// within its payment.
    pub index: u32,
    pub role: NoteRole,
    /// Atoms.
    pub amount: u64,
    /// Hex 64-byte note commitment.
    pub commitment: String,
    pub serial: String,
    pub blinding: String,
    /// Payment notes: the private note opening (hex). NOT public: it reveals the amount and
    /// blinding to whoever reads the wallet file (the file is 0600; see docs/wallet.md).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opening: Option<String>,
    /// Height of the best-chain block that spent this note, once seen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spent_height: Option<u64>,
    /// Which keys own the note when they are not the wallet's own: `claim:<bond>:<epoch>` for
    /// a staking claim (a fresh derived capability per claim, `crate::stake`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

impl Note {
    /// Whether the note has a reward origin (reward maturity applies, and spends claim
    /// `OriginKindClaim::Reward`). The genesis premine (`LaunchReserve`) is an ordinary origin:
    /// unlocked, spendable once final (genesis always is).
    pub fn is_reward(&self) -> bool {
        !matches!(self.role, NoteRole::Payment | NoteRole::LaunchReserve)
    }
}

/// A payment this wallet built, proved and submitted, until it is final or expires.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSpend {
    /// Mempool payment id (hex) as returned by `submitpayment`.
    pub id: String,
    /// Commitments of the spent notes (hex).
    pub inputs: Vec<String>,
    /// Their nullifiers (hex), as published in the statement.
    pub nullifiers: Vec<String>,
    /// Output commitments (hex).
    pub outputs: Vec<String>,
    /// Atoms to the recipient, fee and change.
    pub amount: u64,
    pub fee: u64,
    pub change: u64,
    /// Recipient fingerprint (or contact label).
    pub to: String,
    pub reference_height: u64,
    /// The payment can be mined in blocks up to this height; after it, it can never be mined
    /// and the inputs are released.
    pub valid_until_height: u64,
    /// Unix seconds when it was submitted.
    pub created_unix: u64,
    /// Best-chain height that mined it, once seen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mined_height: Option<u64>,
    /// The payment registers this wallet's address for its short form (absent in older
    /// files: false).
    #[serde(default, skip_serializing_if = "is_false")]
    pub registration: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockRef {
    pub height: u64,
    /// Hex block id.
    pub id: String,
}

/// Blocks whose payments are held in memory until they are decrypted.
const KEPT_BLOCKS: usize = 2000;

/// Scan cursor and found notes (the public part of the wallet file).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanState {
    /// Contiguous best-chain blocks last scanned, oldest first (at most `RETAINED_BLOCK_IDS`).
    pub recent: Vec<BlockRef>,
    pub notes: Vec<Note>,
    /// Payment notes a rewind took off the scanned chain. Their openings are kept: when the
    /// output shows up again in a scanned block the note is back without the keys.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rewound: Vec<Note>,
    /// Heights of scanned blocks with payments whose outputs were not trial-decrypted yet.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub undecrypted: Vec<u64>,
    /// The payments of blocks in `undecrypted` and the block id, as scanned. The others are asked
    /// of the node again.
    #[serde(skip)]
    pub kept: BTreeMap<u64, ([u8; 64], Vec<Vec<u8>>)>,
    /// Digest of the payments of each block in `undecrypted` ([`payments_digest`]), as it was
    /// scanned. Absent for a block marked by an older version.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub marked_payments: BTreeMap<u64, String>,
    /// Note commitment (hex) to its nullifier (hex), learned with the keys. Kept across rescans.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub nullifiers: BTreeMap<String, String>,
    /// Submitted payments not final yet.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending: Vec<PendingSpend>,
    /// The node's finalized height at the last sync: the latest final stake checkpoint.
    #[serde(default)]
    pub finalized: u64,
    /// The node's anchor height at the last sync: a payment note at or below it can be spent
    /// (the chain takes its note root as an anchor). Deep enough, not final.
    #[serde(default)]
    pub anchor: u64,
    /// The chain's reward maturity in blocks, learned at sync (0: the dev schedule's
    /// [`crate::REWARD_MATURITY`]; main 20,160, test 2,880).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub reward_maturity: u64,
    /// First height to scan (a restore's `--birthday`; 0 scans from genesis).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub birthday: u64,
    /// When this wallet's keys were made here (Unix seconds; 0: unknown, restored, or used
    /// already: light mode decides once, from the headers it checked, where the scan starts).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub created_unix: u64,
    /// Blocks below this height were made before this wallet and are not scanned (light mode,
    /// a new wallet). `birthday` stays as it was given, so [`Self::rescan`] can go back to it.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub passed: u64,
    /// Genesis time of the chain this state was scanned on (0: not yet known).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub genesis_time: u64,
    /// Note commitment (hex) -> subaddress index, for notes paid to a subaddress (index 0, the
    /// primary address, is not stored).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub address_of: BTreeMap<String, u32>,
    /// Payments this wallet sent, kept after they are final (outgoing history and sender
    /// payment proofs).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sent: Vec<SentPayment>,
    /// Staking claim capabilities to look for (`stake::capability_digest` to note key). Kept
    /// across rescans.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub claim_watch: BTreeMap<String, String>,
    /// Outputs this wallet built itself outside payments (bond exits): commitment to opening.
    /// Kept across rescans.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub expected_outputs: BTreeMap<String, ExpectedOutput>,
    /// The commitment sets asked of public nodes for spend witnesses, by input set
    /// ([`crate::light::WitnessSets`]). Kept across rescans.
    #[serde(default, skip_serializing_if = "crate::light::WitnessSets::is_empty")]
    pub witness_sets: crate::light::WitnessSets,
    /// Light mode: the header states this wallet checked itself, oldest first
    /// ([`crate::headers::HeaderChain`]); the last one is the scanned tip.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<String>,
    /// Transfers the wallet server started under a caller's request id, by that id
    /// ([`crate::wallet_rpc`]). Kept across rescans.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub transfer_requests: BTreeMap<String, TransferRequest>,
    /// Background jobs of the wallet server by job number ([`crate::wallet_rpc`]), so that a
    /// restarted server answers for them and takes up the unfinished ones. Kept across rescans.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub jobs: BTreeMap<u64, JobRecord>,
    /// Payments the user confirmed while no note covered them yet: the desktop wallet sends
    /// each once one does. Kept across rescans.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub queued_sends: Vec<QueuedSend>,
    /// The search of the blocks a public node serves for spends of newly learned notes, while
    /// it is not finished ([`crate::receive`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spend_search: Option<SpendSearch>,
}

/// Digest (hex) of a block's payments, from the statement digests its id binds.
pub(crate) fn payments_digest(statements: impl Iterator<Item = [u8; 64]>) -> String {
    let mut h = Sha3_256::new();
    for d in statements {
        h.update(d);
    }
    hex::encode(h.finalize())
}

/// [`payments_digest`] of the statements themselves.
pub(crate) fn statements_digest(statements: &[Vec<u8>]) -> String {
    payments_digest(statements.iter().map(|raw| Sha3_512::digest(raw).into()))
}

/// How far a search for spends got: blocks below `next` were searched for the notes `notes`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendSearch {
    pub next: u64,
    /// Note commitments (hex).
    pub notes: Vec<String>,
    /// Nullifier (hex) to the height that spends it.
    pub found: BTreeMap<String, u64>,
}

/// A payment the user confirmed that waits for a spendable note. The recipient is kept as it
/// was resolved when the user confirmed it, so later contact edits cannot redirect it; amount
/// and fee as typed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedSend {
    /// The recipient capability (hex). Empty in a payment queued by an older wallet: it is
    /// dropped, not sent.
    #[serde(default)]
    pub to: String,
    /// The recipient's subaddress tag (hex, zero: none).
    #[serde(default)]
    pub tag: String,
    /// Contact label or fingerprint, for display only.
    #[serde(default)]
    pub label: String,
    pub amount: String,
    pub fee: String,
    /// When the user confirmed it (unix seconds).
    pub created_unix: u64,
}

/// One background job of the wallet server: what was asked and how far it got.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobRecord {
    /// `transfer`, `register`, `register-others`, `consolidate`, `auto-consolidate` or
    /// `auto-split`.
    pub kind: String,
    /// `preparing`, `consolidating`, `proving`, `sending`, `submitted`, `unconfirmed` or
    /// `failed`. `sending`: the payment is recorded as pending under `payment_id` and is being
    /// handed to the node.
    pub status: String,
    pub created_unix: u64,
    /// Unix seconds of the last change of this record.
    #[serde(default)]
    pub updated_unix: u64,
    /// The caller's request id of a `transfer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// A transfer's recipient capability and subaddress tag (hex).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub recipient: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tag: String,
    #[serde(default)]
    pub amount: u64,
    #[serde(default)]
    pub fee: u64,
    #[serde(default)]
    pub max_inputs: u32,
    /// Merge notes first when the payment needs more than `max_inputs`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub auto_merge: bool,
    /// A consolidation's threshold, notes per merge and most merges.
    #[serde(default, skip_serializing_if = "is_zero32")]
    pub many: u32,
    #[serde(default, skip_serializing_if = "is_zero32")]
    pub merge_inputs: u32,
    #[serde(default, skip_serializing_if = "is_zero32")]
    pub max_merges: u32,
    /// Merges submitted so far.
    #[serde(default)]
    pub merges: u64,
    /// Payment ids of the merges of the current round, until they are final or expired.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub merge_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commitment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// How often a restarted server took the job up again.
    #[serde(default, skip_serializing_if = "is_zero32")]
    pub resumed: u32,
    /// Other capabilities (hex) a `register-others` job registers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registrations: Vec<String>,
    /// The height of the block that holds the job's payment, as the last sync saw it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mined_height: Option<u64>,
    /// The recipients of a `transfer-many` job, in the caller's order (`recipient`, `tag` and
    /// `amount` above are then the first one's and the total).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destinations: Vec<JobDestination>,
    /// The recipient outputs (hex) of a `transfer-many` payment, in the order of `destinations`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commitments: Vec<String>,
}

/// One recipient of a `transfer-many` job.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobDestination {
    /// Capability and subaddress tag (hex).
    pub recipient: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tag: String,
    pub amount: u64,
}

impl JobRecord {
    /// No longer worked on: `submitted`, `unconfirmed` or `failed`.
    pub fn is_done(&self) -> bool {
        matches!(self.status.as_str(), "submitted" | "unconfirmed" | "failed")
    }
}

fn is_zero32(v: &u32) -> bool {
    *v == 0
}

/// One `transfer` of the wallet server made under a request id: a repeat of the call gets
/// this instead of a second payment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferRequest {
    /// SHA3-256 (hex) over the request's address, amount and fee: a repeat must match.
    pub digest: String,
    /// The job the first call started.
    pub job: u64,
    pub created_unix: u64,
    /// The last saved state of the job: `started`, `submitted`, `unconfirmed` or `failed`.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commitment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// One payment this wallet built and submitted: the recipient output's opening lets the sender
/// prove the payment later (`crate::payproof`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentPayment {
    /// Mempool payment id (hex).
    pub id: String,
    /// The recipient output's commitment (hex).
    pub commitment: String,
    /// The recipient output's note opening (hex). NOT public: it reveals this note's amount
    /// and blinding (but not its nullifier).
    pub opening: String,
    /// The recipient's capability (hex).
    pub recipient: String,
    /// Contact label or fingerprint.
    pub to: String,
    pub amount: u64,
    pub fee: u64,
    /// Commitments of the spent notes (hex).
    pub inputs: Vec<String>,
    /// The change output(s) to ourselves (hex), not shown as incoming transfers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub change_outputs: Vec<String>,
    pub created_unix: u64,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

/// An output whose opening this wallet already knows (it built it), e.g. a bond exit's note.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedOutput {
    pub amount: u64,
    /// Hex private note opening (as `Note::opening`).
    pub opening: String,
    /// Hex bond nullifier the exit publishes.
    pub bond_nullifier: String,
}

/// What one block contributed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockScan {
    pub new_notes: usize,
    /// Openings with our capability whose commitment did not match: ignored.
    pub forged: usize,
    /// Our notes this block spent.
    pub spent: usize,
    /// Reward openings for a commitment we already hold: not credited again.
    pub duplicate: usize,
}

/// Result of applying a block.
#[derive(Debug, PartialEq, Eq)]
pub enum Apply {
    Applied(BlockScan),
    /// The block does not extend our cursor (wrong height or parent): the chain changed.
    Mismatch,
}

/// Unspent notes at the scanned tip. `total` leaves out the notes a pending send spends and
/// counts the change on its way, so a payment never makes funds look gone; `spendable` is the
/// part of `mature` not locked by a pending send.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Balance {
    pub total: u64,
    pub mature: u64,
    pub immature: u64,
    pub miner: u64,
    pub development: u64,
    pub staking: u64,
    /// Emission v2 founders' reward notes.
    pub founder: u64,
    /// Emission v2 genesis premine (launch reserve) notes.
    pub launch_reserve: u64,
    /// Received payment outputs (including our own change).
    pub received: u64,
    /// Notes locked by a submitted payment that is not mined yet (not in `total`).
    pub pending_out: u64,
    pub spendable: u64,
    /// This wallet's payment notes waiting for confirmations, and the change of its own
    /// payments before it is found (in `total`, not in `immature`).
    pub confirming: u64,
    /// The height from which the first of them can be spent (0: none).
    pub confirming_at: u64,
    /// Tip height the maturity was computed at.
    pub tip: u64,
}

impl ScanState {
    /// Last scanned block, if any.
    pub fn cursor(&self) -> Option<&BlockRef> {
        self.recent.last()
    }

    /// Height of the next block to scan.
    pub fn next_height(&self) -> u64 {
        self.cursor().map_or(self.first_height(), |c| c.height + 1)
    }

    /// Height of the first block a scan of this wallet reads.
    pub fn first_height(&self) -> u64 {
        self.birthday.max(self.passed)
    }

    /// Subaddress index a note was paid to (0: the primary address).
    pub fn address_index(&self, commitment: &str) -> u32 {
        self.address_of.get(commitment).copied().unwrap_or(0)
    }

    /// Oldest height we still hold an id for.
    pub fn oldest(&self) -> Option<u64> {
        self.recent.first().map(|r| r.height)
    }

    /// Id we recorded at `height`, if retained.
    pub fn id_at(&self, height: u64) -> Option<&str> {
        let first = self.oldest()?;
        let i = usize::try_from(height.checked_sub(first)?).ok()?;
        self.recent.get(i).map(|r| r.id.as_str())
    }

    /// Scan one block for notes paying `capability` on `chain_id`/`protocol_version`.
    pub fn apply(&mut self, b: &ScanBlock, capability: &[u8], chain_id: [u8; 32], protocol_version: u32) -> Apply {
        self.apply_addresses(b, &[(0, capability)], chain_id, protocol_version)
    }

    /// As [`apply`](Self::apply), for reward notes paying any of `addresses` (index,
    /// capability bytes); notes to a subaddress are recorded in `address_of`.
    pub fn apply_addresses(&mut self, b: &ScanBlock, addresses: &[(u32, &[u8])], chain_id: [u8; 32], protocol_version: u32) -> Apply {
        if b.height != self.next_height() {
            return Apply::Mismatch;
        }
        if let Some(c) = self.cursor() {
            if c.id != hex::encode(b.parent) {
                return Apply::Mismatch;
            }
        }
        let mut out = BlockScan::default();
        let block_id = hex::encode(b.id);
        for (i, raw) in b.reward_openings.iter().enumerate() {
            let Ok(o) = RewardOpening::from_bytes(raw) else { continue };
            let Some(&(index, _)) = addresses.iter().find(|(_, c)| *c == o.capability.as_slice()) else {
                continue;
            };
            let published = b.reward_outputs.get(i);
            match o.commitment(chain_id, protocol_version) {
                Ok(c) if Some(&c) == published && self.notes.iter().any(|n| n.commitment == hex::encode(c)) => {
                    // Same commitment as a note we already hold (in this or an earlier block):
                    // one opening, one spendable note. Credit it once (burning-bug class).
                    out.duplicate += 1;
                }
                Ok(c) if Some(&c) == published => {
                    out.new_notes += 1;
                    if index != 0 {
                        self.address_of.insert(hex::encode(c), index);
                    }
                    self.notes.push(Note {
                        height: b.height,
                        block_id: block_id.clone(),
                        index: i as u32,
                        role: o.role.into(),
                        amount: o.amount,
                        commitment: hex::encode(c),
                        serial: hex::encode(o.serial),
                        blinding: hex::encode(o.blinding),
                        opening: None,
                        spent_height: None,
                        key: None,
                    });
                }
                _ => out.forged += 1,
            }
        }
        self.apply_stake(b, &block_id, chain_id, protocol_version, &mut out);
        for raw in &b.payment_statements {
            let Ok(s) = PaymentStatement::from_bytes(raw) else { continue };
            for (j, o) in s.outputs.iter().enumerate() {
                let c = hex::encode(o.commitment);
                if let Some(i) = self.rewound.iter().position(|n| n.commitment == c) {
                    let mut n = self.rewound.remove(i);
                    if !self.notes.iter().any(|m| m.commitment == c) {
                        n.height = b.height;
                        n.block_id = block_id.clone();
                        n.index = j as u32;
                        n.spent_height = None;
                        self.notes.push(n);
                        out.new_notes += 1;
                    }
                }
            }
            for nf in s.input_nullifiers.iter().map(hex::encode) {
                for p in self.pending.iter_mut().filter(|p| p.nullifiers.contains(&nf)) {
                    p.mined_height.get_or_insert(b.height);
                }
                for n in self.notes.iter_mut().filter(|n| n.spent_height.is_none()) {
                    if self.nullifiers.get(&n.commitment) == Some(&nf) {
                        n.spent_height = Some(b.height);
                        out.spent += 1;
                    }
                }
            }
        }
        if !b.payment_statements.is_empty() {
            self.undecrypted.push(b.height);
            if self.kept.len() < KEPT_BLOCKS {
                self.kept.insert(b.height, (b.id, b.payment_statements.clone()));
            }
            self.marked_payments.insert(b.height, statements_digest(&b.payment_statements));
        }
        if !self.rewound.is_empty() {
            // Found again another way (a bond exit, trial decryption).
            let gone: HashSet<&str> = self.rewound.iter().map(|r| r.commitment.as_str()).collect();
            let back: HashSet<&str> = self.notes.iter().map(|n| n.commitment.as_str()).filter(|c| gone.contains(c)).collect();
            if !back.is_empty() {
                self.rewound.retain(|r| !back.contains(r.commitment.as_str()));
            }
        }
        self.recent.push(BlockRef { height: b.height, id: block_id });
        if self.recent.len() > RETAINED_BLOCK_IDS {
            let extra = self.recent.len() - RETAINED_BLOCK_IDS;
            self.recent.drain(..extra);
        }
        Apply::Applied(out)
    }

    /// Stake transactions of a block: bond creations and exits spend (our inputs, our bonds),
    /// attestations mint claim notes (ours when the claim capability is watched), and exits
    /// create the output note we built.
    fn apply_stake(&mut self, b: &ScanBlock, block_id: &str, chain_id: [u8; 32], protocol_version: u32, out: &mut BlockScan) {
        use z0_stake::{AttestationStatement, BondCreateStatement, BondExitStatement};
        let mut spent_now: Vec<String> = Vec::new();
        for (i, (kind, raw)) in b.stake_statements.iter().enumerate() {
            match kind {
                1 => {
                    if let Ok(s) = BondCreateStatement::from_bytes(raw) {
                        spent_now.extend(s.input_nullifiers.iter().map(hex::encode));
                    }
                }
                2 => {
                    let Ok(s) = BondExitStatement::from_bytes(raw) else { continue };
                    let nf = hex::encode(s.bond_nullifier);
                    spent_now.push(nf.clone());
                    let c = hex::encode(s.output.commitment);
                    if let Some(e) = self.expected_outputs.get(&c).filter(|e| e.bond_nullifier == nf) {
                        if !self.notes.iter().any(|n| n.commitment == c) {
                            out.new_notes += 1;
                            self.notes.push(Note {
                                height: b.height,
                                block_id: block_id.to_string(),
                                index: i as u32,
                                role: NoteRole::Payment,
                                amount: e.amount,
                                commitment: c,
                                serial: String::new(),
                                blinding: String::new(),
                                opening: Some(e.opening.clone()),
                                spent_height: None,
                                key: None,
                            });
                        }
                    }
                }
                3 => {
                    let Ok(s) = AttestationStatement::from_bytes(raw) else { continue };
                    let Some(key) = self.claim_watch.get(&crate::stake::capability_digest(&s.claim.capability)) else { continue };
                    let Ok(o) = RewardOpening::from_bytes(&s.claim.to_bytes().unwrap_or_default()) else { continue };
                    match (o.commitment(chain_id, protocol_version), s.claim_commitment()) {
                        (Ok(c), Ok(published)) if c == published => {
                            let c = hex::encode(c);
                            if !self.notes.iter().any(|n| n.commitment == c) {
                                out.new_notes += 1;
                                self.notes.push(Note {
                                    height: b.height,
                                    block_id: block_id.to_string(),
                                    index: i as u32,
                                    role: NoteRole::Staking,
                                    amount: o.amount,
                                    commitment: c,
                                    serial: hex::encode(o.serial),
                                    blinding: hex::encode(o.blinding),
                                    opening: None,
                                    spent_height: None,
                                    key: Some(key.clone()),
                                });
                            }
                        }
                        _ => out.forged += 1,
                    }
                }
                _ => {}
            }
        }
        for nf in spent_now {
            for p in self.pending.iter_mut().filter(|p| p.nullifiers.contains(&nf)) {
                p.mined_height.get_or_insert(b.height);
            }
            for n in self.notes.iter_mut().filter(|n| n.spent_height.is_none()) {
                if self.nullifiers.get(&n.commitment) == Some(&nf) {
                    n.spent_height = Some(b.height);
                    out.spent += 1;
                }
            }
        }
    }

    /// Forget everything above `height` (keep `height` itself). If `height` is older than the
    /// retained ids, reset completely (rescan from genesis). Returns blocks unwound.
    pub fn rewind_to(&mut self, height: u64) -> u64 {
        let before = self.next_height();
        match self.oldest() {
            Some(first) if height >= first => {
                let keep = usize::try_from(height - first + 1).unwrap_or(usize::MAX);
                self.recent.truncate(keep);
                self.set_aside(|n| n.height > height);
                for n in &mut self.notes {
                    if n.spent_height.is_some_and(|h| h > height) {
                        n.spent_height = None;
                    }
                }
                for p in &mut self.pending {
                    if p.mined_height.is_some_and(|h| h > height) {
                        p.mined_height = None;
                    }
                }
                self.undecrypted.retain(|h| *h <= height);
                self.kept.retain(|h, _| *h <= height);
                self.marked_payments.retain(|h, _| *h <= height);
                if let Some(s) = &mut self.spend_search {
                    s.next = s.next.min(height + 1);
                    s.found.retain(|_, h| *h <= height);
                }
            }
            _ => self.reset(),
        }
        before - self.next_height()
    }

    /// Forget everything learned on an earlier chain of the network (it started again from a
    /// new genesis): blocks, notes, sends, queued sends and jobs. Only the keys, kept outside
    /// the scan state, carry over.
    pub fn start_new_chain(&mut self, genesis_time: u64) {
        *self = ScanState { genesis_time, ..ScanState::default() };
    }

    /// Drop sends, queued sends and jobs made before the chain's genesis: they belong to an
    /// earlier chain of the network. Returns how many were dropped.
    pub fn drop_before_genesis(&mut self, genesis_time: u64) -> usize {
        // An hour of slack for a clock that was a little behind.
        let old = |t: u64| t != 0 && t.saturating_add(3600) < genesis_time;
        if genesis_time == 0 {
            return 0;
        }
        let before = self.pending.len() + self.sent.len() + self.queued_sends.len() + self.jobs.len() + self.transfer_requests.len();
        self.pending.retain(|p| !old(p.created_unix));
        self.sent.retain(|p| !old(p.created_unix));
        self.queued_sends.retain(|q| !old(q.created_unix));
        self.jobs.retain(|_, j| !old(j.created_unix));
        self.transfer_requests.retain(|_, r| !old(r.created_unix));
        before - (self.pending.len() + self.sent.len() + self.queued_sends.len() + self.jobs.len() + self.transfer_requests.len())
    }

    /// Forget all blocks and notes (a rescan from genesis finds them again). Pending sends and
    /// learned nullifiers are kept; pending sends are no longer considered mined.
    pub fn reset(&mut self) {
        self.recent.clear();
        self.set_aside(|_| true);
        self.undecrypted.clear();
        self.kept.clear();
        self.marked_payments.clear();
        self.spend_search = None;
        for p in &mut self.pending {
            p.mined_height = None;
        }
    }

    /// As [`Self::reset`], and scan again from the birthday the wallet was given, whatever was
    /// passed over when it was new.
    pub fn rescan(&mut self) {
        self.passed = 0;
        self.created_unix = 0;
        self.reset();
    }

    /// Drop the notes `off` selects; payment notes with an opening go to `rewound`.
    fn set_aside(&mut self, off: impl Fn(&Note) -> bool) {
        let (gone, keep): (Vec<Note>, Vec<Note>) = std::mem::take(&mut self.notes).into_iter().partition(|n| off(n));
        self.notes = keep;
        for n in gone {
            if n.role == NoteRole::Payment && n.key.is_none() && n.opening.is_some() && !self.rewound.iter().any(|m| m.commitment == n.commitment) {
                self.rewound.push(n);
            }
        }
    }

    /// Whether a registration of this wallet's address waits to be mined.
    pub fn registration_pending(&self) -> bool {
        self.pending.iter().any(|p| p.registration && p.mined_height.is_none())
    }

    /// Whether a not-yet-mined pending send spends this note.
    pub fn is_pending(&self, n: &Note) -> bool {
        self.pending.iter().any(|p| p.mined_height.is_none() && p.inputs.contains(&n.commitment))
    }

    /// The reward maturity this wallet applies (the chain's, learned at sync).
    pub fn maturity(&self) -> u64 {
        if self.reward_maturity == 0 {
            crate::REWARD_MATURITY
        } else {
            self.reward_maturity
        }
    }

    /// The highest block whose payment notes can be spent: the anchor height, or the finalized
    /// height if that is higher.
    pub fn spendable_height(&self) -> u64 {
        self.anchor.max(self.finalized)
    }

    /// Whether `n` can be spent now: unspent, not locked by a pending send, its block at or
    /// below the anchor height (so an eligible anchor contains it) and, for rewards, mature at
    /// the scanned tip.
    pub fn is_spendable(&self, n: &Note) -> bool {
        self.is_ripe(n) && !self.is_pending(n)
    }

    /// [`Self::is_spendable`] whether or not a pending send locks `n`.
    fn is_ripe(&self, n: &Note) -> bool {
        let tip = self.cursor().map_or(0, |c| c.height);
        n.spent_height.is_none() && n.height <= self.spendable_height() && (!n.is_reward() || is_mature_after(n.height, tip, self.maturity()))
    }

    /// The commitments pending sends lock, for [`Self::is_pending`] of many notes: a wallet
    /// keeps its mined sends as pending until they are final, which can be all of them.
    pub fn locked(&self) -> HashSet<&str> {
        self.pending.iter().filter(|p| p.mined_height.is_none()).flat_map(|p| p.inputs.iter().map(String::as_str)).collect()
    }

    /// Every note that can be spent now ([`Self::is_spendable`]).
    pub fn spendable_notes(&self) -> impl Iterator<Item = &Note> {
        let locked = self.locked();
        self.notes.iter().filter(move |n| self.is_ripe(n) && !locked.contains(n.commitment.as_str()))
    }

    /// Drop pending sends that can no longer be mined (`tip >= valid_until_height` and not
    /// mined: their inputs are spendable again) and those mined at or below the finalized
    /// height (done). Returns (expired, completed).
    pub fn settle_pending(&mut self, tip: u64) -> (usize, usize) {
        let before = self.pending.len();
        let finalized = self.finalized;
        // A note spent at or below the finalized height is never asked for again.
        let notes = &self.notes;
        self.witness_sets.forget_spent(|c| notes.iter().any(|n| n.commitment == c && n.spent_height.is_some_and(|h| h <= finalized)));
        let mut expired = 0;
        self.pending.retain(|p| match p.mined_height {
            None if tip >= p.valid_until_height => {
                expired += 1;
                false
            }
            Some(h) if h <= finalized => false,
            _ => true,
        });
        (expired, before - self.pending.len() - expired)
    }

    /// Balance at the scanned tip (unspent notes only).
    pub fn balance(&self) -> Balance {
        self.balance_with("")
    }

    /// Our outputs of payments this wallet sent that are not notes yet: the change, and the
    /// payment itself when it pays `own` (this wallet's capability, hex). Each with the height
    /// from which it can be spent.
    pub fn unfound_outputs(&self, own: &str) -> Vec<(u64, u64)> {
        let tip = self.cursor().map_or(0, |c| c.height);
        let lag = tip.saturating_sub(self.spendable_height());
        let mut out = Vec::new();
        let mut payments: HashMap<&str, Vec<&SentPayment>> = HashMap::new();
        for s in &self.sent {
            payments.entry(&s.id).or_default().push(s);
        }
        let known: HashSet<&str> = self.notes.iter().map(|n| n.commitment.as_str()).collect();
        for p in &self.pending {
            // A payment to several recipients has one entry per recipient; the change is the
            // first of its other outputs.
            let Some(sent) = payments.get(p.id.as_str()) else { continue };
            let first = sent[0];
            let mut own_outputs = Vec::new();
            if p.change > 0 && !first.change_outputs.is_empty() {
                own_outputs.push((first.change_outputs[0].as_str(), p.change));
            }
            for s in sent {
                if !own.is_empty() && s.recipient == own && s.amount > 0 {
                    own_outputs.push((s.commitment.as_str(), s.amount));
                }
            }
            let at = p.mined_height.unwrap_or(tip + 1) + lag;
            for (c, amount) in own_outputs {
                if !known.contains(c) {
                    out.push((amount, at));
                }
            }
        }
        out
    }

    /// [`Self::balance`] counting the outputs [`Self::unfound_outputs`] finds for `own`.
    pub fn balance_with(&self, own: &str) -> Balance {
        let tip = self.cursor().map_or(0, |c| c.height);
        let lag = tip.saturating_sub(self.spendable_height());
        let mut b = Balance { tip, ..Balance::default() };
        let confirm = |b: &mut Balance, amount: u64, at: u64| {
            b.confirming = b.confirming.saturating_add(amount);
            b.confirming_at = if b.confirming_at == 0 { at } else { b.confirming_at.min(at) };
        };
        for (amount, at) in self.unfound_outputs(own) {
            b.total = b.total.saturating_add(amount);
            confirm(&mut b, amount, at);
        }
        let locked = self.locked();
        for n in self.notes.iter().filter(|n| n.spent_height.is_none()) {
            let pending = locked.contains(n.commitment.as_str());
            if pending {
                b.pending_out = b.pending_out.saturating_add(n.amount);
            } else {
                b.total = b.total.saturating_add(n.amount);
            }
            let mature = if n.is_reward() { is_mature_after(n.height, tip, self.maturity()) } else { n.height <= self.spendable_height() };
            if mature {
                b.mature = b.mature.saturating_add(n.amount);
            } else if n.is_reward() {
                b.immature = b.immature.saturating_add(n.amount);
            } else if !pending {
                confirm(&mut b, n.amount, n.height + lag);
            }
            if !pending && self.is_ripe(n) {
                b.spendable = b.spendable.saturating_add(n.amount);
            }
            let role = match n.role {
                NoteRole::Miner => &mut b.miner,
                NoteRole::Development => &mut b.development,
                NoteRole::Staking => &mut b.staking,
                NoteRole::Payment => &mut b.received,
                NoteRole::Founder => &mut b.founder,
                NoteRole::LaunchReserve => &mut b.launch_reserve,
            };
            *role = role.saturating_add(n.amount);
        }
        b
    }
}

/// Parse a 64-byte hex id.
pub(crate) fn hex64(s: &str, what: &str) -> Result<[u8; 64], WalletError> {
    hex::decode(s).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| WalletError::Format(format!("{what}: expected 64-byte hex")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use z0_ledger::issuance::SplitIssuance;
    use z0_relation::WalletKeys;

    #[test]
    fn witness_sets_are_stored_and_dropped_with_their_spent_input() {
        use crate::light::{spend_witness_kept, RealInput};
        struct Public(u32);
        impl crate::NodeRpc for Public {
            fn call(&mut self, method: &str, p: serde_json::Value) -> Result<serde_json::Value, crate::WalletError> {
                match method {
                    "getanchors" => Ok(serde_json::json!({"anchors": [{"height": 50}]})),
                    "getblocks" => {
                        let (from, count) = (p["from"].as_u64().unwrap(), p["count"].as_u64().unwrap());
                        let blocks: Vec<serde_json::Value> = (from..from + count)
                            .map(|h| {
                                self.0 += 1;
                                serde_json::json!({"height": h, "id": hex::encode([1u8; 64]), "parent": hex::encode([0u8; 64]),
                                    "reward_outputs": [hex::encode([(self.0 % 251) as u8 + 1; 64])], "reward_openings": []})
                            })
                            .collect();
                        Ok(serde_json::json!({"tip_height": 60, "blocks": blocks}))
                    }
                    _ => Err(crate::WalletError::Node("busy".into())),
                }
            }
            fn third_party(&self) -> bool {
                true
            }
        }
        // A file written before the field existed loads with no sets.
        let mut s: ScanState = serde_json::from_str(r#"{"recent":[],"notes":[]}"#).unwrap();
        assert!(s.witness_sets.is_empty() && !serde_json::to_string(&s).unwrap().contains("witness_sets"));
        let c = hex::encode([0xEEu8; 64]);
        s.notes.push(Note { height: 5, block_id: String::new(), index: 0, role: NoteRole::Miner, amount: 1, commitment: c.clone(), serial: String::new(), blinding: String::new(), opening: None, spent_height: None, key: None });
        // A failed witness request leaves its set in the state, and so in the wallet file.
        assert!(spend_witness_kept(&mut Public(0), &[RealInput { commitment: [0xEE; 64], height: 5, reward: true }], &s.witness_sets).is_err());
        let set = s.witness_sets.get(&[c.clone()]).unwrap();
        assert!(set.contains(&c) && set.len() > 1);
        let back: ScanState = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(back.witness_sets.get(&[c.clone()]), Some(set.clone()));
        assert_eq!(back, s);
        // Kept over a rescan and while the spend is not final; dropped once it is.
        s.reset();
        assert_eq!(s.witness_sets.len(), 1);
        s.notes.push(Note { height: 5, block_id: String::new(), index: 0, role: NoteRole::Miner, amount: 1, commitment: c.clone(), serial: String::new(), blinding: String::new(), opening: None, spent_height: Some(20), key: None });
        s.finalized = 19;
        s.settle_pending(25);
        assert_eq!(s.witness_sets.len(), 1);
        s.finalized = 20;
        s.settle_pending(26);
        assert!(s.witness_sets.is_empty());
    }

    #[test]
    fn an_earlier_chain_is_forgotten_and_a_fresh_wallet_is_left_alone() {
        let genesis = 1_797_033_600;
        let send = |id: &str, t: u64| -> PendingSpend {
            serde_json::from_str(&format!(r#"{{"id":"{id}","inputs":[],"nullifiers":[],"outputs":[],"amount":1,"fee":1,"change":0,"to":"x","reference_height":1,"valid_until_height":90,"created_unix":{t}}}"#)).unwrap()
        };
        let mut s = ScanState { birthday: 9, finalized: 56, ..ScanState::default() };
        s.pending = vec![send("old", genesis - 86_400), send("new", genesis + 60)];
        s.queued_sends.push(QueuedSend { created_unix: genesis - 86_400, ..QueuedSend::default() });
        assert_eq!(s.drop_before_genesis(genesis), 2);
        assert_eq!(s.pending.len(), 1);
        assert_eq!(s.pending[0].id, "new");
        assert_eq!(s.drop_before_genesis(genesis), 0);

        s.start_new_chain(genesis);
        assert_eq!(s, ScanState { genesis_time: genesis, ..ScanState::default() });

        let mut fresh = ScanState::default();
        fresh.pending.push(send("now", genesis + 3600));
        let before = fresh.clone();
        assert_eq!(fresh.drop_before_genesis(genesis), 0);
        assert_eq!(fresh, before);
    }

    #[test]
    fn pending_sends_of_older_files_load_and_registrations_are_marked() {
        // A pending send as written before the registration flag existed.
        let old = r#"{"id":"aa","inputs":["c1"],"nullifiers":["n1"],"outputs":["o1","o2"],"amount":0,"fee":1000000,"change":5,
            "to":"self","reference_height":7,"valid_until_height":70,"created_unix":1}"#;
        let p: PendingSpend = serde_json::from_str(old).unwrap();
        assert!(!p.registration && p.mined_height.is_none());
        // Written back without the flag, so an older wallet reads the same bytes.
        assert!(!serde_json::to_string(&p).unwrap().contains("registration"));
        let mut s = ScanState::default();
        s.pending.push(p.clone());
        // A zero amount alone is not a registration (a merge or an exact change note can pay 0).
        assert!(!s.registration_pending());
        s.pending.push(PendingSpend { id: "bb".into(), registration: true, ..p });
        assert!(s.registration_pending());
        let back: ScanState = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(back, s);
        s.pending[1].mined_height = Some(9);
        assert!(!s.registration_pending());
    }

    const CHAIN: [u8; 32] = *b"z0-dev\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

    fn cap() -> Vec<u8> {
        WalletKeys::generate().unwrap().recipient_capability(CHAIN).unwrap().to_bytes()
    }

    fn id(tag: u64, height: u64) -> [u8; 64] {
        let mut b = [0u8; 64];
        b[..8].copy_from_slice(&tag.to_be_bytes());
        b[8..16].copy_from_slice(&height.to_be_bytes());
        b
    }

    /// A block at `height` on branch `tag` paying `miner` (60%) and `dev` (10%) like consensus.
    fn block(tag: u64, height: u64, parent_tag: u64, miner: &[u8], dev: &[u8]) -> ScanBlock {
        let rule = SplitIssuance { chain_id: CHAIN, protocol_version: 1, development_capability: dev.to_vec() };
        let (outs, opens) = rule.rewards_for(height, 0, miner, &id(tag, height)).unwrap();
        let parent = if height == 0 { [0; 64] } else { id(parent_tag, height - 1) };
        ScanBlock { height, id: id(tag, height), parent, reward_outputs: outs, reward_openings: opens, payment_statements: vec![], stake_statements: vec![] }
    }

    fn chain(state: &mut ScanState, tag: u64, from: u64, to: u64, parent_tag: u64, miner: &[u8], dev: &[u8]) -> usize {
        let mut found = 0;
        for h in from..=to {
            let pt = if h == from { parent_tag } else { tag };
            match state.apply(&block(tag, h, pt, miner, dev), miner, CHAIN, 1) {
                Apply::Applied(s) => found += s.new_notes,
                Apply::Mismatch => panic!("mismatch at {h}"),
            }
        }
        found
    }

    #[test]
    fn own_vs_foreign_notes() {
        let (mine, other, dev) = (cap(), cap(), cap());
        let mut s = ScanState::default();
        // Genesis (no rewards), then blocks alternating our miner and a foreign one.
        assert_eq!(chain(&mut s, 1, 0, 0, 0, &mine, &dev), 0);
        for h in 1..=4u64 {
            let miner = if h % 2 == 0 { &mine } else { &other };
            let b = block(1, h, 1, miner, &dev);
            assert!(matches!(s.apply(&b, &mine, CHAIN, 1), Apply::Applied(_)));
        }
        assert_eq!(s.notes.len(), 2);
        assert!(s.notes.iter().all(|n| n.role == NoteRole::Miner && n.index == 0 && n.height % 2 == 0));
        let (miner_amt, _, dev_amt) = z0_ledger::issuance::block_split(2, 0).unwrap();
        assert_eq!(s.notes[0].amount, miner_amt);
        let bal = s.balance();
        assert_eq!(bal.total, 2 * miner_amt);
        assert_eq!(bal.miner, bal.total);
        assert_eq!(bal.immature, bal.total);
        assert_eq!(bal.mature, 0);
        assert_eq!(bal.tip, 4);
        // Scanning as the development fund finds the 10% notes.
        let mut d = ScanState::default();
        for h in 0..=2u64 {
            assert!(matches!(d.apply(&block(1, h, 1, &mine, &dev), &dev, CHAIN, 1), Apply::Applied(_)));
        }
        assert_eq!(d.balance().development, 2 * dev_amt);
        assert_eq!(d.notes[0].index, 1);
    }

    /// A pool block pays 256 miners; each wallet finds its own note and nothing else. Prints
    /// the time of one scan of the block (`--nocapture`).
    #[test]
    fn one_note_among_the_miner_notes_of_a_pool_block() {
        use z0_ledger::issuance::{EmissionIssuance, MAX_MINER_OUTPUTS};
        use z0_ledger::z0_core::{Amount, EmissionParams, SupplyState};
        let caps: Vec<Vec<u8>> = (0..MAX_MINER_OUTPUTS + 3).map(|_| cap()).collect();
        let (miners, fixed) = caps.split_at(MAX_MINER_OUTPUTS);
        let rule = EmissionIssuance {
            split: SplitIssuance { chain_id: CHAIN, protocol_version: 1, development_capability: fixed[0].clone() },
            emission: EmissionParams::main(),
            founders: [fixed[1].clone(), fixed[2].clone()],
            launch_reserve: fixed[0].clone(),
        };
        let budget = SupplyState::new(Amount::ZERO, Amount::ZERO).unwrap().block_budget_for(rule.emission, 1);
        let payouts: Vec<(Vec<u8>, u64)> = miners[1..].iter().enumerate().map(|(i, c)| (c.clone(), 2_000_000 + i as u64)).collect();
        let (outs, opens) = rule.rewards_for_budget_with_payouts(1, &budget, 0, &miners[0], &payouts, &id(1, 1)).unwrap();
        let b = ScanBlock { height: 1, id: id(1, 1), parent: id(1, 0), reward_outputs: outs, reward_openings: opens, payment_statements: vec![], stake_statements: vec![] };
        let rest = budget.miner().atomic() - payouts.iter().map(|p| p.1).sum::<u64>();
        for (who, amount) in [(40usize, 2_000_039u64), (0, rest)] {
            let mut s = ScanState::default();
            chain(&mut s, 1, 0, 0, 0, &miners[who], &fixed[0]);
            let start = std::time::Instant::now();
            assert!(matches!(s.apply(&b, &miners[who], CHAIN, 1), Apply::Applied(_)));
            eprintln!("scan of a block with {} reward notes: {:.2} ms", b.reward_outputs.len(), start.elapsed().as_secs_f64() * 1000.0);
            assert_eq!(s.notes.len(), 1);
            assert_eq!((s.notes[0].amount, s.notes[0].index, s.notes[0].role), (amount, who as u32, NoteRole::Miner));
        }
    }

    /// A claimed reward account arrives as an ordinary note: no reward maturity.
    #[test]
    fn claim_note_is_an_ordinary_note() {
        let (mine, dev) = (cap(), cap());
        let mut s = ScanState::default();
        chain(&mut s, 1, 0, 0, 0, &mine, &dev);
        let mut b = block(1, 1, 1, &mine, &dev);
        let claim = RewardOpening { role: RewardRole::Claim, capability: mine.clone(), amount: 777, serial: [5; 32], blinding: [6; 32] };
        b.reward_outputs.push(claim.commitment(CHAIN, 1).unwrap());
        b.reward_openings.push(claim.to_bytes());
        assert!(matches!(s.apply(&b, &mine, CHAIN, 1), Apply::Applied(_)));
        let note = s.notes.iter().find(|n| n.amount == 777).unwrap();
        assert_eq!(note.role, NoteRole::Payment);
        assert!(!note.is_reward());
        assert!(s.notes.iter().any(|n| n.is_reward()));
    }

    #[test]
    fn forged_opening_is_ignored() {
        let (mine, dev) = (cap(), cap());
        let mut s = ScanState::default();
        chain(&mut s, 1, 0, 0, 0, &mine, &dev);
        // A block claiming a bigger amount for us: the opening no longer matches its commitment.
        let mut b = block(1, 1, 1, &mine, &dev);
        let mut o = RewardOpening::from_bytes(&b.reward_openings[0]).unwrap();
        o.amount *= 100;
        b.reward_openings[0] = o.to_bytes();
        match s.apply(&b, &mine, CHAIN, 1) {
            Apply::Applied(r) => assert_eq!((r.new_notes, r.forged), (0, 1)),
            Apply::Mismatch => panic!(),
        }
        // An opening with no commitment at its index is ignored too.
        let mut b = block(1, 2, 1, &mine, &dev);
        b.reward_outputs.clear();
        match s.apply(&b, &mine, CHAIN, 1) {
            Apply::Applied(r) => assert_eq!((r.new_notes, r.forged), (0, 1)),
            Apply::Mismatch => panic!(),
        }
        // Garbage openings are skipped.
        let mut b = block(1, 3, 1, &mine, &dev);
        b.reward_openings[0] = vec![1, 2, 3];
        assert!(matches!(s.apply(&b, &mine, CHAIN, 1), Apply::Applied(BlockScan { new_notes: 0, forged: 0, spent: 0, duplicate: 0 })));
        assert!(s.notes.is_empty());
        // Wrong chain id: the commitment cannot match.
        let b = block(1, 4, 1, &mine, &dev);
        assert!(matches!(s.apply(&b, &mine, [9; 32], 1), Apply::Applied(BlockScan { new_notes: 0, forged: 1, spent: 0, duplicate: 0 })));
    }

    #[test]
    fn reorg_rewind() {
        let (mine, dev) = (cap(), cap());
        let mut s = ScanState::default();
        assert_eq!(chain(&mut s, 1, 0, 10, 1, &mine, &dev), 10);
        // A block from another branch does not extend the cursor.
        assert_eq!(s.apply(&block(2, 11, 2, &mine, &dev), &mine, CHAIN, 1), Apply::Mismatch);
        assert_eq!(s.apply(&block(1, 13, 1, &mine, &dev), &mine, CHAIN, 1), Apply::Mismatch);
        // Fork at 7: rewind keeps 0..=7, then branch 2 continues from it.
        assert_eq!(s.id_at(7), Some(hex::encode(id(1, 7)).as_str()));
        assert_eq!(s.rewind_to(7), 3);
        assert_eq!(s.next_height(), 8);
        assert_eq!(s.notes.len(), 7);
        assert_eq!(chain(&mut s, 2, 8, 12, 1, &mine, &dev), 5);
        assert_eq!(s.notes.len(), 12);
        assert_eq!(s.cursor().unwrap().id, hex::encode(id(2, 12)));
        // Older than anything retained: full reset.
        s.recent.drain(..5); // pretend ids below 5 were pruned
        assert_eq!(s.oldest(), Some(5));
        assert_eq!(s.rewind_to(3), 13);
        assert_eq!(s.next_height(), 0);
        assert!(s.notes.is_empty());
    }

    #[test]
    fn retention_is_bounded() {
        let mine = cap();
        let mut s = ScanState::default();
        for h in 0..(RETAINED_BLOCK_IDS as u64 + 10) {
            let b = ScanBlock { height: h, id: id(1, h), parent: if h == 0 { [0; 64] } else { id(1, h - 1) }, reward_outputs: vec![], reward_openings: vec![], payment_statements: vec![], stake_statements: vec![] };
            assert!(matches!(s.apply(&b, &mine, CHAIN, 1), Apply::Applied(_)));
        }
        assert_eq!(s.recent.len(), RETAINED_BLOCK_IDS);
        assert_eq!(s.oldest(), Some(10));
        assert_eq!(s.next_height(), RETAINED_BLOCK_IDS as u64 + 10);
    }

    #[test]
    fn balance_maturity_split() {
        let mut s = ScanState::default();
        let note = |height, role, amount| Note {
            height,
            block_id: String::new(),
            index: 0,
            role,
            amount,
            commitment: String::new(),
            serial: String::new(),
            blinding: String::new(),
            opening: None,
            spent_height: None,
            key: None,
        };
        s.notes = vec![note(1, NoteRole::Miner, 600), note(2, NoteRole::Miner, 60), note(3, NoteRole::Development, 10)];
        s.recent = vec![BlockRef { height: 10_082, id: String::new() }];
        let b = s.balance();
        // 1 + 10080 <= 10082 and 2 + 10080 <= 10082 are mature; 3 + 10080 > 10082 is not.
        assert_eq!((b.total, b.mature, b.immature), (670, 660, 10));
        assert_eq!((b.miner, b.development, b.staking), (660, 10, 0));
        // Emission v2 notes keep their own roles (and mature like rewards).
        s.notes.push(note(0, NoteRole::LaunchReserve, 5_000));
        s.notes.push(note(4, NoteRole::Founder, 7));
        let b = s.balance();
        assert_eq!((b.launch_reserve, b.founder, b.development), (5_000, 7, 10));
        assert_eq!(b.mature, 5_660);
        // The premine is an ordinary origin (unlocked); founders' notes are rewards.
        assert!(!note(0, NoteRole::LaunchReserve, 1).is_reward());
        assert!(note(0, NoteRole::Founder, 1).is_reward());
        assert_eq!(NoteRole::from(RewardRole::Founder), NoteRole::Founder);
        assert_eq!(NoteRole::from(RewardRole::LaunchReserve), NoteRole::LaunchReserve);
        assert_eq!(serde_json::to_string(&NoteRole::LaunchReserve).unwrap(), "\"launch-reserve\"");
    }

    /// Burning-bug class: a commitment we already hold is credited once, whether it repeats in
    /// the same block or comes back in a later one (the ledger refuses both, but the wallet trusts
    /// its node and must not double-count if a node or an older ledger lets them through).
    #[test]
    fn duplicate_reward_commitment_is_credited_once() {
        let (mine, dev) = (cap(), cap());
        let mut s = ScanState::default();
        chain(&mut s, 1, 0, 0, 0, &mine, &dev);
        // Same opening twice in one block.
        let mut b = block(1, 1, 1, &mine, &dev);
        b.reward_outputs.push(b.reward_outputs[0]);
        b.reward_openings.push(b.reward_openings[0].clone());
        match s.apply(&b, &mine, CHAIN, 1) {
            Apply::Applied(r) => assert_eq!((r.new_notes, r.duplicate), (1, 1)),
            Apply::Mismatch => panic!(),
        }
        assert_eq!(s.notes.len(), 1);
        let credited = s.balance().total;
        // The same opening again in the next block.
        let mut b2 = block(1, 2, 1, &mine, &dev);
        b2.reward_outputs[0] = b.reward_outputs[0];
        b2.reward_openings[0] = b.reward_openings[0].clone();
        match s.apply(&b2, &mine, CHAIN, 1) {
            Apply::Applied(r) => assert_eq!((r.new_notes, r.duplicate), (0, 1)),
            Apply::Mismatch => panic!(),
        }
        assert_eq!(s.notes.len(), 1);
        assert_eq!(s.balance().total, credited);
        // After a rewind below the first occurrence the note can be found again (once).
        s.rewind_to(0);
        assert!(s.notes.is_empty());
        assert!(matches!(s.apply(&b, &mine, CHAIN, 1), Apply::Applied(BlockScan { new_notes: 1, duplicate: 1, .. })));
        assert_eq!(s.notes.len(), 1);
    }
}
