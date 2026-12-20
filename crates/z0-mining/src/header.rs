//! z0 child block header (wire format v2, 181 bytes, fixed):
//!
//!   version u32 LE | family u8 (index into the network's proof families) | parent [64]
//!   (ledger block id) | height u64 LE | body_root [64] | time u64 LE | target [32] (exact
//!   little-endian target of that family)
//!
//! * `aux_hash` = SHA256d(header bytes): the z0 commitment a seal binds (AuxPoW: in the parent
//!   coinbase; QPoW: the nonce's high 256 bits). It covers `family`, so a seal for one family can
//!   never be presented for the other.
//! * `commitment` = SHA3-512 over the header bytes: the ledger `header_commitment`, so the ledger
//!   block id binds the header, and the header binds every body byte through `body_root`.
//!
//! The AuxPoW witness is not part of either hash (it is the seal over them).
//!
//! From the state commitment height (the 1.2.0 fork) the body root also binds the
//! commitment of the chain state after the parent block (`committed_body_root`,
//! `z0_ledger::commitment`). The header keeps its size and layout.

// sha2 0.10 and sha3 0.12 implement different `digest` major versions; import both traits.
use sha2::{Digest as _, Sha256};
use sha3::{Digest as _, Sha3_512};
use z0_ledger::{BlockBody, BlockId, BodyDigest, StakeTx, TxDigest};

use crate::big::U320;

pub const HEADER_VERSION: u32 = 2;
pub const HEADER_BYTES: usize = 4 + 1 + 64 + 8 + 64 + 8 + 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChildHeader {
    pub version: u32,
    pub family: u8,
    pub parent: BlockId,
    pub height: u64,
    pub body_root: [u8; 64],
    pub time: u64,
    pub target: [u8; 32],
}

impl ChildHeader {
    pub fn to_bytes(&self) -> [u8; HEADER_BYTES] {
        let mut out = [0u8; HEADER_BYTES];
        let mut at = 0;
        for field in [
            &self.version.to_le_bytes()[..],
            &[self.family],
            &self.parent,
            &self.height.to_le_bytes(),
            &self.body_root,
            &self.time.to_le_bytes(),
            &self.target,
        ] {
            out[at..at + field.len()].copy_from_slice(field);
            at += field.len();
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != HEADER_BYTES {
            return None;
        }
        Some(Self {
            version: u32::from_le_bytes(bytes[0..4].try_into().ok()?),
            family: bytes[4],
            parent: bytes[5..69].try_into().ok()?,
            height: u64::from_le_bytes(bytes[69..77].try_into().ok()?),
            body_root: bytes[77..141].try_into().ok()?,
            time: u64::from_le_bytes(bytes[141..149].try_into().ok()?),
            target: bytes[149..181].try_into().ok()?,
        })
    }

    pub fn target_value(&self) -> U320 {
        U320::from_le_bytes(&self.target)
    }

    /// Merged-mining hash (internal byte order).
    pub fn aux_hash(&self) -> [u8; 32] {
        sha256d(&self.to_bytes())
    }

    /// Ledger header commitment.
    pub fn commitment(&self) -> [u8; 64] {
        let mut h = Sha3_512::new();
        h.update(b"z0.mining.child-header.v2");
        h.update(self.to_bytes());
        h.finalize().into()
    }
}

/// Digest of every body byte except the header commitment (reward outputs and openings,
/// payment statements, proofs and reference heights).
pub fn body_root(body: &BlockBody) -> [u8; 64] {
    body_root_full(body, &[])
}

/// As `body_root`, also binding a stake section. Without stake transactions it equals the
/// `body_root` of before staking; a stake section appends kind, statement and proof digests and
/// the reference height of every stake transaction.
pub fn body_root_full(body: &BlockBody, stake: &[StakeTx]) -> [u8; 64] {
    body_root_anchored(body, stake, None)
}

/// As `body_root_full`, also binding a parent-anchoring section digest
/// (`anchor::anchor_digest`: relayed headers and anchor declarations). `None` gives exactly
/// `body_root_full`, so blocks without anchoring keep their pre-anchoring body root.
///
/// Version 2 binds every body field the ledger block id binds: the reward outputs and their
/// openings (in the encoding the block carries, so a full opening and a by-handle opening of
/// one note give different roots), and each payment's statement, proof and reference height.
/// One header therefore fits exactly one body, and a relayer cannot re-encode a sealed block
/// into a second valid block with another ledger id.
pub fn body_root_anchored(body: &BlockBody, stake: &[StakeTx], anchors: Option<&[u8; 64]>) -> [u8; 64] {
    body_root_of_digest(&BodyDigest::of(body, stake), anchors)
}

/// SHA3-512 of a transaction's statement and of its proof, as the body root and the ledger
/// block id bind them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxDigests {
    pub statement: [u8; 64],
    pub proof: [u8; 64],
}

impl TxDigests {
    pub fn of(statement: &[u8], proof: &[u8]) -> Self {
        Self { statement: Sha3_512::digest(statement).into(), proof: Sha3_512::digest(proof).into() }
    }
}

/// `body_root_anchored` with the statement and proof digests of every payment and stake
/// transaction supplied (same order as the transactions), so that no proof is hashed. `None`
/// unless there is exactly one digest pair per transaction. The digests must be those of the
/// transactions' own bytes: a caller that kept them from an earlier hash of the same bytes.
pub fn body_root_from_digests(
    body: &BlockBody,
    stake: &[StakeTx],
    payment_digests: &[TxDigests],
    stake_digests: &[TxDigests],
    anchors: Option<&[u8; 64]>,
) -> Option<[u8; 64]> {
    Some(body_root_of_digest(&body_digest_from(body, stake, payment_digests, stake_digests)?, anchors))
}

/// `BodyDigest::of` with the statement and proof digests supplied, under the conditions of
/// [`body_root_from_digests`]: no proof is hashed.
pub fn body_digest_from(body: &BlockBody, stake: &[StakeTx], payment_digests: &[TxDigests], stake_digests: &[TxDigests]) -> Option<BodyDigest> {
    if payment_digests.len() != body.payments.len() || stake_digests.len() != stake.len() {
        return None;
    }
    let tx = |kind: u8, d: &TxDigests, reference_height: u64, suite: u16| TxDigest { kind, statement: d.statement, proof: d.proof, reference_height, suite };
    Some(BodyDigest {
        header_commitment: body.header_commitment,
        reward_outputs: body.reward_outputs.clone(),
        reward_openings: body.reward_openings.iter().map(|o| Sha3_512::digest(o).into()).collect(),
        payments: body.payments.iter().zip(payment_digests).map(|(t, d)| tx(0, d, t.reference_height, t.proof_suite)).collect(),
        stake: stake.iter().zip(stake_digests).map(|(t, d)| tx(t.kind as u8, d, t.reference_height, t.proof_suite)).collect(),
        aggregate: body.aggregate.as_ref().map(z0_ledger::aggregate::AggregateSection::digest),
    })
}

/// `body_root_anchored` from the body's digest form (`z0_ledger::BodyDigest`): what a client
/// without the proofs recomputes to hold a body to its header.
pub fn body_root_of_digest(body: &BodyDigest, anchors: Option<&[u8; 64]>) -> [u8; 64] {
    let mut h = Sha3_512::new();
    h.update(b"z0.mining.body.v2");
    h.update((body.reward_outputs.len() as u32).to_le_bytes());
    for c in &body.reward_outputs {
        h.update(c);
    }
    h.update((body.reward_openings.len() as u32).to_le_bytes());
    for o in &body.reward_openings {
        h.update(o);
    }
    h.update((body.payments.len() as u32).to_le_bytes());
    for tx in &body.payments {
        h.update(tx.statement);
        h.update(tx.proof);
        h.update(tx.reference_height.to_le_bytes());
    }
    if !body.stake.is_empty() {
        h.update(b"z0.mining.stake.v1");
        h.update((body.stake.len() as u32).to_le_bytes());
        for tx in &body.stake {
            h.update([tx.kind]);
            h.update(tx.statement);
            h.update(tx.proof);
            h.update(tx.reference_height.to_le_bytes());
        }
    }
    // Payment suites (AG-1): absent when every payment is suite 1 (pre-suite commitments).
    let suites = body.payment_suites();
    if !suites.is_empty() {
        h.update(b"z0.mining.payment-suites.v1");
        h.update((suites.len() as u32).to_le_bytes());
        for (index, suite) in suites {
            h.update(index.to_le_bytes());
            h.update(suite.to_le_bytes());
        }
    }
    // Stake proof suites (AG-1): absent when every stake transaction is suite 1.
    let stake_suites = body.stake_suites();
    if !stake_suites.is_empty() {
        h.update(b"z0.mining.stake-suites.v1");
        h.update((stake_suites.len() as u32).to_le_bytes());
        for (index, suite) in stake_suites {
            h.update(index.to_le_bytes());
            h.update(suite.to_le_bytes());
        }
    }
    // Aggregate section: absent from every block without aggregated payments.
    if let Some(a) = &body.aggregate {
        h.update(b"z0.mining.payment-aggregate.v1");
        h.update([a.version]);
        h.update(a.root_suite.to_le_bytes());
        h.update(a.count.to_le_bytes());
        h.update(a.proof);
    }
    // Parent anchoring (docs/parent-anchoring.md): absent when the block has no anchor section.
    if let Some(d) = anchors {
        h.update(b"z0.mining.anchors.v1");
        h.update(d);
    }
    h.finalize().into()
}

/// The body root of a block that commits to the chain state after its parent: `body` is the
/// root of `body_root_of_digest`, `state` the parent's `z0_ledger::ChainState` commitment.
pub fn committed_body_root(body: &[u8; 64], state: &[u8; 64]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    h.update(b"z0.mining.body.committed.v1");
    h.update(body);
    h.update(state);
    h.finalize().into()
}

pub fn sha256d(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(Sha256::digest(bytes)).into()
}
