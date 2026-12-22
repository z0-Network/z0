//! Epoch roots: one recursive proof that every payment and stake proof of a range of blocks
//! verified.
//!
//! A pruned block keeps its proofs only by digest, so a node that syncs it in digest form can
//! check everything but its proofs. An epoch root closes that gap without a consensus change:
//! its public input is [`EpochRules::statement_digest`] over the range, i.e. every
//! proof-carrying transaction of the range in block order with the context its proof was
//! checked against, which a node recomputes while it replays the statements. Roots are not part
//! of any block. Any node may build one; a node without one falls back to the proofs or to the
//! assume-valid checkpoint.
//!
//! Epoch `k` of length `n` is the heights `[k n, (k + 1) n)`.

use sha3::{Digest, Sha3_512};
use z0_relation::Digest64;

use crate::stake::StakeKind;
use crate::{BlockId, ChainParams};

/// The only root encoding so far.
pub const ROOT_VERSION: u8 = 1;

/// Largest root proof the encoding takes. The node's limit is [`EpochRules::max_proof_bytes`].
pub const MAX_EPOCH_PROOF_BYTES: usize = 16 << 20;

/// Root bytes besides the proof: version, root suite, start, end, last id, count, proof length.
pub const ROOT_OVERHEAD: usize = 1 + 2 + 8 + 8 + 64 + 4 + 4;

const DIGEST_DOMAIN: &[u8] = b"z0.ledger.epoch-statements.v1";

/// Kind byte of a payment entry; stake entries carry their [`StakeKind`] byte.
pub const PAYMENT: u8 = 0;

/// Whether a stake transaction of `kind` is attested by epoch roots: every kind whose proof the
/// digest form of a block drops. Evidence keeps its proofs, since the ledger reads them when it
/// applies the block.
pub fn attested(kind: StakeKind) -> bool {
    !matches!(kind, StakeKind::Evidence | StakeKind::VoteEvidence)
}

/// One proof-carrying transaction as a root attests it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochEntry {
    /// [`PAYMENT`] or the stake kind byte.
    pub kind: u8,
    pub suite: u16,
    /// SHA3-512 of the canonical statement.
    pub statement: Digest64,
    /// The context the proof is verified against: `encode_context` of a payment's transport
    /// context, or the bytes a stake fact binds.
    pub context: Vec<u8>,
}

/// The entries of one block of the active chain, in body order (payments, then stake).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochBlock {
    pub height: u64,
    pub id: BlockId,
    pub entries: Vec<EpochEntry>,
}

/// An epoch root as nodes store and exchange it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochRoot {
    pub version: u8,
    pub root_suite: u16,
    /// First height of the range.
    pub start: u64,
    /// First height after the range.
    pub end: u64,
    /// Id of the block at `end - 1`.
    pub last: BlockId,
    /// Number of attested entries.
    pub count: u32,
    pub proof: Vec<u8>,
}

impl EpochRoot {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ROOT_OVERHEAD + self.proof.len());
        out.push(self.version);
        out.extend_from_slice(&self.root_suite.to_be_bytes());
        out.extend_from_slice(&self.start.to_be_bytes());
        out.extend_from_slice(&self.end.to_be_bytes());
        out.extend_from_slice(&self.last);
        out.extend_from_slice(&self.count.to_be_bytes());
        out.extend_from_slice(&(self.proof.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.proof);
        out
    }

    /// Inverse of [`encode`](Self::encode); `None` for anything else, trailing bytes included.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < ROOT_OVERHEAD {
            return None;
        }
        let (head, proof) = bytes.split_at(ROOT_OVERHEAD);
        let u64_at = |i: usize| u64::from_be_bytes(head[i..i + 8].try_into().unwrap());
        let u32_at = |i: usize| u32::from_be_bytes(head[i..i + 4].try_into().unwrap());
        let len = u32_at(87) as usize;
        if len != proof.len() || len > MAX_EPOCH_PROOF_BYTES {
            return None;
        }
        Some(Self {
            version: head[0],
            root_suite: u16::from_be_bytes([head[1], head[2]]),
            start: u64_at(3),
            end: u64_at(11),
            last: head[19..83].try_into().unwrap(),
            count: u32_at(83),
            proof: proof.to_vec(),
        })
    }
}

/// A suite the root key verifies, with the digest of the leaf key it pins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochLeafKey {
    /// A stake suite (otherwise a payment suite).
    pub stake: bool,
    pub suite: u16,
    pub key: Digest64,
}

/// Verifies a root proof. It pins its own keys; `statement(i)` gives the canonical statement
/// bytes of `entries[i]`, which the leaves' public values are computed from.
pub trait EpochRootVerifier: Send + Sync {
    fn verify(&self, digest: &Digest64, entries: &[&EpochEntry], statement: &dyn Fn(usize) -> Option<Vec<u8>>, proof: &[u8]) -> Result<(), String>;
}

/// Proves a root over `entries`, in order: `statements[i]` and `proofs[i]` are the canonical
/// statement and the proof of `entries[i]`. `digest` is the statement digest the root is for.
pub trait EpochRootProver: Send + Sync {
    fn prove(&self, digest: &Digest64, entries: &[&EpochEntry], statements: &[Vec<u8>], proofs: &[Vec<u8>]) -> Result<Vec<u8>, String>;
}

/// Inverse of [`crate::encode_context`]; `None` for any other length.
pub fn decode_context(bytes: &[u8]) -> Option<z0_relation::TransportContext> {
    if bytes.len() != 32 + 4 + 32 + 64 + 8 + 64 + 8 {
        return None;
    }
    let (chain_id, rest) = bytes.split_at(32);
    let (pv, rest) = rest.split_at(4);
    let (tag, rest) = rest.split_at(32);
    let (anchor, rest) = rest.split_at(64);
    let (count, rest) = rest.split_at(8);
    let (root, parent) = rest.split_at(64);
    Some(z0_relation::TransportContext {
        chain_id: chain_id.try_into().ok()?,
        protocol_version: u32::from_be_bytes(pv.try_into().ok()?),
        validation_tag: tag.try_into().ok()?,
        anchor: anchor.try_into().ok()?,
        origin_count: u64::from_be_bytes(count.try_into().ok()?),
        origin_root: root.try_into().ok()?,
        parent_height: u64::from_be_bytes(parent.try_into().ok()?),
    })
}

/// The epoch root rules of a release.
pub struct EpochRules {
    pub root_suite: u16,
    /// Blocks per epoch.
    pub length: u64,
    pub max_proof_bytes: usize,
    pub leaves: Vec<EpochLeafKey>,
    pub verifier: Box<dyn EpochRootVerifier>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EpochReject {
    UnknownVersion,
    WrongRootSuite,
    /// The range is not one epoch.
    NotAnEpoch,
    /// The blocks are not the range, in order, ending at the root's last id.
    WrongBlocks,
    CountMismatch,
    ProofSize,
    /// An entry's suite is not one the root key covers.
    LeafNotCovered { height: u64, index: usize },
    Root(String),
}

impl EpochRules {
    /// The epoch of `height`: its first height and the first height after it.
    pub fn epoch_of(&self, height: u64) -> (u64, u64) {
        let start = height - height % self.length.max(1);
        (start, start.saturating_add(self.length.max(1)))
    }

    pub fn leaf_key(&self, kind: u8, suite: u16) -> Option<&Digest64> {
        let stake = kind != PAYMENT;
        self.leaves.iter().find(|l| l.stake == stake && l.suite == suite).map(|l| &l.key)
    }

    /// The root's public input over `blocks`: chain, root suite, range, every block id with its
    /// entries, each entry with the leaf key the rules pin for it. Also returns the entry count.
    pub fn statement_digest(&self, params: &ChainParams, blocks: &[EpochBlock]) -> Result<(Digest64, u32), EpochReject> {
        let (first, last) = match (blocks.first(), blocks.last()) {
            (Some(f), Some(l)) => (f, l),
            _ => return Err(EpochReject::WrongBlocks),
        };
        let count: usize = blocks.iter().map(|b| b.entries.len()).sum();
        let count = u32::try_from(count).map_err(|_| EpochReject::CountMismatch)?;
        let mut h = Framed::new(DIGEST_DOMAIN);
        h.field(&params.chain_id);
        h.field(&params.protocol_version.to_be_bytes());
        h.field(&params.validation_tag);
        h.field(&self.root_suite.to_be_bytes());
        h.field(&first.height.to_be_bytes());
        h.field(&(last.height + 1).to_be_bytes());
        h.field(&count.to_be_bytes());
        for b in blocks {
            h.field(&b.id);
            h.field(&(b.entries.len() as u32).to_be_bytes());
            for (index, e) in b.entries.iter().enumerate() {
                let key = self.leaf_key(e.kind, e.suite).ok_or(EpochReject::LeafNotCovered { height: b.height, index })?;
                h.field(&[e.kind]);
                h.field(&e.suite.to_be_bytes());
                h.field(key);
                h.field(&e.statement);
                h.field(&e.context);
            }
        }
        Ok((h.finish(), count))
    }

    /// Checks `root` against `blocks`, which must be the epoch's blocks of the caller's chain in
    /// height order, and returns its statement digest. `statement(height, index)` gives the
    /// canonical statement bytes of an entry.
    pub fn check(
        &self,
        params: &ChainParams,
        root: &EpochRoot,
        blocks: &[EpochBlock],
        statement: &dyn Fn(u64, usize) -> Option<Vec<u8>>,
    ) -> Result<Digest64, EpochReject> {
        if root.version != ROOT_VERSION {
            return Err(EpochReject::UnknownVersion);
        }
        if root.root_suite != self.root_suite {
            return Err(EpochReject::WrongRootSuite);
        }
        if self.length == 0 || root.start % self.length != 0 || root.end != root.start.saturating_add(self.length) {
            return Err(EpochReject::NotAnEpoch);
        }
        let in_order = blocks.len() as u64 == self.length && blocks.iter().zip(root.start..).all(|(b, h)| b.height == h);
        if !in_order || blocks.last().map(|b| b.id) != Some(root.last) {
            return Err(EpochReject::WrongBlocks);
        }
        if root.proof.is_empty() || root.proof.len() > self.max_proof_bytes.min(MAX_EPOCH_PROOF_BYTES) {
            return Err(EpochReject::ProofSize);
        }
        let (digest, count) = self.statement_digest(params, blocks)?;
        if count != root.count {
            return Err(EpochReject::CountMismatch);
        }
        let place: Vec<(u64, usize)> = blocks.iter().flat_map(|b| (0..b.entries.len()).map(move |i| (b.height, i))).collect();
        let entries: Vec<&EpochEntry> = blocks.iter().flat_map(|b| &b.entries).collect();
        let lookup = |i: usize| place.get(i).and_then(|(h, j)| statement(*h, *j));
        self.verifier.verify(&digest, &entries, &lookup, &root.proof).map_err(EpochReject::Root)?;
        Ok(digest)
    }
}

/// The framing of `crate::hash`, fed one field at a time.
struct Framed(Sha3_512);

impl Framed {
    fn new(domain: &[u8]) -> Self {
        let mut h = Sha3_512::new();
        h.update((domain.len() as u32).to_be_bytes());
        h.update(domain);
        Self(h)
    }

    fn field(&mut self, f: &[u8]) {
        self.0.update((f.len() as u64).to_be_bytes());
        self.0.update(f);
    }

    fn finish(self) -> Digest64 {
        self.0.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_streamed_digest_frames_like_the_ledger_hash() {
        let mut h = Framed::new(b"d");
        h.field(b"ab");
        h.field(b"");
        assert_eq!(h.finish(), crate::hash(b"d", &[b"ab", b""]));
    }

    #[test]
    fn a_context_decodes_to_what_was_encoded() {
        let c = z0_relation::TransportContext {
            chain_id: [1; 32],
            protocol_version: 2,
            validation_tag: [3; 32],
            anchor: [4; 64],
            origin_count: 5,
            origin_root: [6; 64],
            parent_height: 7,
        };
        let bytes = crate::encode_context(&c);
        assert_eq!(decode_context(&bytes), Some(c));
        assert_eq!(decode_context(&bytes[1..]), None);
    }

    #[test]
    fn a_root_round_trips_and_refuses_other_lengths() {
        let r = EpochRoot { version: ROOT_VERSION, root_suite: 9, start: 2880, end: 5760, last: [7; 64], count: 3, proof: vec![1, 2, 3] };
        let bytes = r.encode();
        assert_eq!(bytes.len(), ROOT_OVERHEAD + 3);
        assert_eq!(EpochRoot::decode(&bytes), Some(r));
        assert_eq!(EpochRoot::decode(&bytes[..bytes.len() - 1]), None);
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(EpochRoot::decode(&longer), None);
        assert_eq!(EpochRoot::decode(&bytes[..ROOT_OVERHEAD - 1]), None);
    }
}
