//! Aggregated payments on the node: the ledger rules of the configured aggregation pins, and
//! the producer side, which folds a template's payments into one root proof.
//!
//! Wallets keep sending plain payments and the mempool keeps holding them. Only a template
//! changes: when the rules are active and a root prover is set, the payments of covered leaf
//! suites leave the block as plain payments and come back aggregated, with one section. A
//! block without a prover, or whose prover fails, simply carries plain payments.

use std::path::Path;

use sha3::{Digest, Sha3_512};
use z0_ledger::aggregate::{self, AggregateSection, AggregationRules, Entry, LeafKey, RootProofVerifier};
use z0_ledger::{Ledger, PaymentTx};
use z0_relation::{Digest64, PaymentStatement};

use crate::node::{NodeError, NodeSuite};
use crate::params::AggregationPins;

/// Makes the root verifier of the aggregation pins instead of its key package (test hook).
pub type RootLoader = dyn Fn(&AggregationPins) -> Box<dyn RootProofVerifier> + Send + Sync;

/// The root verifier of `pins` from its key package. This build verifies no root kind yet, so
/// a node whose network has aggregation rules refuses to start rather than refuse blocks its
/// peers accept.
pub fn root_verifier(pins: &AggregationPins, _dir: &Path) -> Result<Box<dyn RootProofVerifier>, NodeError> {
    Err(NodeError::Params(format!(
        "aggregation: this z0d build verifies no root kind `{}` (root suite {}); refusing to start",
        pins.kind, pins.root_suite
    )))
}

/// The ledger rules of `pins`. Each leaf's key is the pinned manifest of its payment suite.
pub fn rules(pins: &AggregationPins, suites: &[NodeSuite], verifier: Box<dyn RootProofVerifier>) -> Result<AggregationRules, NodeError> {
    pins.check().map_err(NodeError::Params)?;
    let mut leaves = Vec::with_capacity(pins.leaves.len());
    for l in &pins.leaves {
        let s = suites.iter().find(|s| s.suite == *l).ok_or_else(|| NodeError::Params(format!("aggregation: leaf suite {l} is not a configured payment suite")))?;
        let key = hex::decode(&s.manifest_sha3_512).ok().and_then(|b| Digest64::try_from(b).ok()).ok_or_else(|| NodeError::Params(format!("aggregation: suite {l} has no manifest digest")))?;
        leaves.push(LeafKey { suite: *l, key });
    }
    Ok(AggregationRules {
        root_suite: pins.root_suite,
        activation_height: pins.activation_height,
        sunset_height: pins.sunset_height,
        max_root_proof_bytes: pins.max_root_proof_bytes as usize,
        leaves,
        verifier,
    })
}

/// One payment as the root prover folds it.
pub struct Leaf<'a> {
    pub entry: &'a Entry,
    pub statement: &'a [u8],
    pub proof: &'a [u8],
}

/// Proves a root over leaf proofs. The real prover comes with the root key package.
pub trait RootProver: Send + Sync {
    /// A root proof for `digest` over `leaves`, in this order.
    fn prove(&self, digest: &Digest64, leaves: &[Leaf<'_>]) -> Result<Vec<u8>, String>;
}

/// Fewest payments worth a root proof.
pub const MIN_FOLD: usize = 2;

/// Fold the covered payments of a template for the block at `height`: the plain ones keep
/// their order, the folded ones follow in canonical order with empty proofs, and the section
/// carries the root. `None`: nothing to fold (rules not active, or fewer than [`MIN_FOLD`]
/// covered payments).
pub fn fold(ledger: &Ledger, height: u64, prover: &dyn RootProver, payments: &[PaymentTx]) -> Result<Option<(Vec<PaymentTx>, AggregateSection)>, String> {
    let Some(rules) = ledger.aggregation_rules().filter(|r| r.active_at(height)) else { return Ok(None) };
    let mut plain = Vec::new();
    let mut folded: Vec<(&PaymentTx, Entry)> = Vec::new();
    for tx in payments {
        let covered = (!aggregate::is_aggregated(tx.proof_suite)).then(|| rules.leaf_key(tx.proof_suite)).flatten();
        let context = PaymentStatement::from_bytes(&tx.statement).ok().and_then(|s| ledger.context_at(s.anchor, tx.reference_height));
        match covered.zip(context) {
            Some((key, context)) => {
                let entry = Entry { leaf_suite: tx.proof_suite, leaf_key: *key, statement: Sha3_512::digest(&tx.statement).into(), context };
                folded.push((tx, entry));
            }
            None => plain.push(tx.clone()),
        }
    }
    if folded.len() < MIN_FOLD {
        return Ok(None);
    }
    folded.sort_by(|a, b| a.1.statement.cmp(&b.1.statement));
    let entries: Vec<Entry> = folded.iter().map(|(_, e)| e.clone()).collect();
    let digest = aggregate::statement_digest(ledger.params(), rules.root_suite, &entries);
    let leaves: Vec<Leaf<'_>> = folded.iter().map(|(tx, e)| Leaf { entry: e, statement: &tx.statement, proof: &tx.proof }).collect();
    let root_proof = prover.prove(&digest, &leaves)?;
    if root_proof.is_empty() || root_proof.len() > rules.max_root_proof_bytes.min(aggregate::MAX_ROOT_PROOF_BYTES) {
        return Err(format!("root proof of {} bytes is outside the limit", root_proof.len()));
    }
    let count = folded.len() as u32;
    plain.extend(folded.into_iter().map(|(tx, _)| PaymentTx { statement: tx.statement.clone(), proof: vec![], reference_height: tx.reference_height, proof_suite: aggregate::AGGREGATED | tx.proof_suite }));
    Ok(Some((plain, AggregateSection { version: aggregate::SECTION_VERSION, root_suite: rules.root_suite, count, root_proof })))
}
