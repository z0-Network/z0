//! Aggregated payments: one root proof for several payments of a block.
//!
//! An aggregated payment is a [`PaymentTx`](crate::PaymentTx) of suite `AGGREGATED | leaf` with
//! an empty proof and the usual canonical statement. A block with such payments carries one
//! [`AggregateSection`]; its root proof attests every leaf proof against the public input
//! [`statement_digest`], which every node recomputes. Plain and aggregated payments mix, so no
//! block depends on an aggregator.

use sha3::{Digest, Sha3_512};
use z0_relation::{Digest64, TransportContext};

use crate::{encode_context, hash, ChainParams};

/// Suite flag of an aggregated payment; the low 15 bits name its leaf suite.
pub const AGGREGATED: u16 = 0x8000;

/// The only section version so far.
pub const SECTION_VERSION: u8 = 1;

/// Largest root proof the body encoding takes. The consensus limit is
/// [`AggregationRules::max_root_proof_bytes`].
pub const MAX_ROOT_PROOF_BYTES: usize = 16 << 20;

/// Section bytes besides the root proof: version, root suite, count, proof length.
pub const SECTION_OVERHEAD: usize = 1 + 2 + 4 + 4;

const DIGEST_DOMAIN: &[u8] = b"z0.ledger.aggregate-statements.v1";
const FACT_DOMAIN: &[u8] = b"z0.ledger.root-fact.v1";

/// Whether a payment of `suite` is aggregated.
pub fn is_aggregated(suite: u16) -> bool {
    suite & AGGREGATED != 0
}

/// The leaf suite of an aggregated payment (`None`: not aggregated, or a reserved leaf id).
pub fn leaf_suite(suite: u16) -> Option<u16> {
    is_aggregated(suite).then_some(suite & !AGGREGATED).filter(|s| *s >= 2)
}

/// The aggregate section of a block body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AggregateSection {
    pub version: u8,
    pub root_suite: u16,
    /// Number of aggregated payments in the block.
    pub count: u32,
    pub root_proof: Vec<u8>,
}

impl AggregateSection {
    /// Section bytes after the marker: version, root suite, count, proof length, proof.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.version);
        out.extend_from_slice(&self.root_suite.to_be_bytes());
        out.extend_from_slice(&self.count.to_be_bytes());
        out.extend_from_slice(&(self.root_proof.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.root_proof);
    }

    pub fn digest(&self) -> AggregateDigest {
        AggregateDigest { version: self.version, root_suite: self.root_suite, count: self.count, proof: Sha3_512::digest(&self.root_proof).into() }
    }
}

/// What a block id and a body root bind of the section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AggregateDigest {
    pub version: u8,
    pub root_suite: u16,
    pub count: u32,
    /// SHA3-512 of the root proof.
    pub proof: Digest64,
}

/// Verifies a root proof against the statement digest of its block. The verifier pins its own
/// key; the ledger never supplies a verdict.
pub trait RootProofVerifier: Send + Sync {
    fn verify(&self, digest: &Digest64, count: u32, proof: &[u8]) -> Result<(), String>;
}

/// A leaf suite the root key verifies, with the digest of the leaf key it pins (the suite's
/// key manifest SHA3-512).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeafKey {
    pub suite: u16,
    pub key: Digest64,
}

/// The aggregation rules of a chain (`Ledger::set_aggregation`).
pub struct AggregationRules {
    pub root_suite: u16,
    /// First height that may carry an aggregate section.
    pub activation_height: u64,
    /// First height that may no longer carry one (absent = none).
    pub sunset_height: Option<u64>,
    pub max_root_proof_bytes: usize,
    /// The leaf suites the root key covers; an aggregated payment of any other suite is refused.
    pub leaves: Vec<LeafKey>,
    pub verifier: Box<dyn RootProofVerifier>,
}

impl AggregationRules {
    pub fn active_at(&self, height: u64) -> bool {
        self.activation_height <= height && self.sunset_height.is_none_or(|s| height < s)
    }

    pub fn leaf_key(&self, suite: u16) -> Option<&Digest64> {
        self.leaves.iter().find(|l| l.suite == suite).map(|l| &l.key)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AggregateReject {
    /// No aggregation rules are active at the block height.
    NotActive,
    /// Aggregated payments without a section.
    MissingSection,
    /// A section without aggregated payments.
    UnexpectedSection,
    UnknownVersion,
    WrongRootSuite,
    /// The section's count differs from the number of aggregated payments.
    CountMismatch,
    RootProofSize,
    /// An aggregated payment's leaf suite is not one the root key covers.
    LeafNotCovered,
    /// Aggregated statements are not in strictly increasing digest order.
    NotCanonicalOrder,
    /// A statement is both aggregated and plain in the block.
    AlsoPlain,
    /// An aggregated payment carries proof bytes.
    ProofPresent,
    /// The flag names a reserved leaf suite (0 or 1).
    ReservedLeafSuite,
    Root(String),
}

/// One aggregated payment as the root attests it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub leaf_suite: u16,
    /// The leaf key digest the rules pin for `leaf_suite`.
    pub leaf_key: Digest64,
    /// SHA3-512 of the canonical statement.
    pub statement: Digest64,
    /// The context the ledger derives from the statement's anchor and the reference height.
    pub context: TransportContext,
}

/// The root's public input: the ordered entries under the chain's id, version and tag.
pub fn statement_digest(params: &ChainParams, root_suite: u16, entries: &[Entry]) -> Digest64 {
    let mut fields: Vec<Vec<u8>> = vec![
        params.chain_id.to_vec(),
        params.protocol_version.to_be_bytes().to_vec(),
        params.validation_tag.to_vec(),
        root_suite.to_be_bytes().to_vec(),
        (entries.len() as u32).to_be_bytes().to_vec(),
    ];
    for e in entries {
        fields.push(e.leaf_suite.to_be_bytes().to_vec());
        fields.push(e.leaf_key.to_vec());
        fields.push(e.statement.to_vec());
        fields.push(encode_context(&e.context));
    }
    let refs: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
    hash(DIGEST_DOMAIN, &refs)
}

/// Key of a verified root in the ledger's fact cache.
pub fn root_fact(digest: &Digest64, section: &AggregateDigest) -> Digest64 {
    hash(FACT_DOMAIN, &[digest, &[section.version], &section.root_suite.to_be_bytes(), &section.count.to_be_bytes(), &section.proof])
}

/// The section rules that need no proof and no chain state beyond the rules: run before any
/// proof of the block is verified. `flagged` holds `(leaf suite, statement digest)` of the
/// aggregated payments in block order, `plain` the statement digests of the plain ones.
/// Returns whether the block needs a root verification.
pub fn check_section(
    rules: Option<&AggregationRules>,
    height: u64,
    section: Option<&AggregateSection>,
    flagged: &[(u16, Digest64)],
    plain: &[Digest64],
) -> Result<bool, AggregateReject> {
    let section = match (section, flagged.is_empty()) {
        (None, true) => return Ok(false),
        (None, false) => return Err(AggregateReject::MissingSection),
        (Some(_), true) => return Err(AggregateReject::UnexpectedSection),
        (Some(s), false) => s,
    };
    let rules = rules.filter(|r| r.active_at(height)).ok_or(AggregateReject::NotActive)?;
    if section.version != SECTION_VERSION {
        return Err(AggregateReject::UnknownVersion);
    }
    if section.root_suite != rules.root_suite {
        return Err(AggregateReject::WrongRootSuite);
    }
    if section.count as usize != flagged.len() {
        return Err(AggregateReject::CountMismatch);
    }
    if section.root_proof.is_empty() || section.root_proof.len() > rules.max_root_proof_bytes.min(MAX_ROOT_PROOF_BYTES) {
        return Err(AggregateReject::RootProofSize);
    }
    if flagged.iter().any(|(leaf, _)| rules.leaf_key(*leaf).is_none()) {
        return Err(AggregateReject::LeafNotCovered);
    }
    if flagged.windows(2).any(|w| w[0].1 >= w[1].1) {
        return Err(AggregateReject::NotCanonicalOrder);
    }
    if flagged.iter().any(|(_, s)| plain.contains(s)) {
        return Err(AggregateReject::AlsoPlain);
    }
    Ok(true)
}
