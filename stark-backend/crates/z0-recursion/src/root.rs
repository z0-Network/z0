//! The native verifier of a block's root proof.
//!
//! A root key exists per tree depth (`digest::tree_depth` of the count at the chain's fan-in);
//! each pins, through the keys below it, the node keys and the payment leaf key. The verifier
//! picks the key from the count alone, verifies the proof under it, and compares the proof's
//! public values with [`root_statement`] of the payments' public values in block order. Nothing
//! of the proof chooses the key, the count or the order.
//!
//! The root circuit absorbs the count it exposes but does not tie it to its tree: one tree over
//! `[a, b, c]` (the last leaf padded) also proves `[a, b, c, c]`. Both lists hold only proven
//! payments, and the count is bound here, from the list. A list with a repeated statement is
//! refused by the ledger (aggregated statements strictly increasing, nullifiers once), and that
//! rule is what keeps the second list out of a block.

use p3_baby_bear::BabyBear;

use crate::digest::{root_statement, tree_depth};

/// The root keys of one chain: the fan-in of its trees and a proof check per depth.
pub trait RootKeys {
    fn fan_in(&self) -> usize;
    /// The deepest tree with a key.
    fn max_depth(&self) -> usize;
    /// The number of public values of a payment proof under the leaf key.
    fn leaf_len(&self) -> usize;
    /// Verifies `proof` under the root key of `depth` and returns its public values.
    fn verify(&self, depth: usize, proof: &[u8]) -> Result<Vec<BabyBear>, String>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RootError {
    /// No payments.
    Empty,
    /// More payments than the deepest key covers.
    TooDeep { depth: usize, max: usize },
    /// A payment whose public values are not as many as the leaf key's.
    LeafLength { index: usize, len: usize },
    /// The proof does not verify under the key of the count's depth.
    Proof(String),
    /// The proof verifies but attests other payments, another order or another count.
    Statement,
}

/// Verifies a root `proof` for the payments whose proofs have the public values `leaves`, in
/// block order.
pub fn verify_root<K: RootKeys + ?Sized, V: AsRef<[BabyBear]>>(keys: &K, leaves: &[V], proof: &[u8]) -> Result<(), RootError> {
    if leaves.is_empty() {
        return Err(RootError::Empty);
    }
    if let Some((index, v)) = leaves.iter().enumerate().find(|(_, v)| v.as_ref().len() != keys.leaf_len()) {
        return Err(RootError::LeafLength { index, len: v.as_ref().len() });
    }
    let depth = tree_depth(leaves.len(), keys.fan_in());
    if depth > keys.max_depth() {
        return Err(RootError::TooDeep { depth, max: keys.max_depth() });
    }
    let public = keys.verify(depth, proof).map_err(RootError::Proof)?;
    if public != root_statement(leaves, keys.fan_in()) {
        return Err(RootError::Statement);
    }
    Ok(())
}
