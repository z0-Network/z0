//! Trees over proofs of several shapes (leaf keys), and their native verifier.
//!
//! Every shape of the root key gets a subtree, all of one depth `d`: the depth of the largest
//! shape's tree. A smaller shape's top is lifted to `d` by uniform nodes over `fan_in` copies of
//! it, and a shape without proofs is stood in for by its fixed dummy proof, counted as zero. The
//! subtree tops are then joined in shape order by levels of [`crate::circuit::Node`]s of up to
//! `fan_in` children, each child's public values digested under [`MIX_TAG`], and the root over
//! the last node binds the number of real proofs.
//!
//! So the structure above the leaves depends only on `d`: one root key per depth, which pins
//! every subtree key and the dummy of every shape. Within a shape the proofs are in block order;
//! across shapes the order is the shape order, which the verifier knows from the statements.

use p3_baby_bear::BabyBear;

use crate::digest::{node_digest, root_values, tagged_digest, top_digest, tree_depth};

/// Domain tag of a subtree top (or a node of the joining levels) as a child of a joining node.
pub const MIX_TAG: u32 = 5;

/// The top of the subtree over `leaves` lifted to `depth`.
pub fn lifted_top<V: AsRef<[BabyBear]>>(leaves: &[V], fan_in: usize, depth: usize) -> Vec<BabyBear> {
    let natural = tree_depth(leaves.len(), fan_in);
    assert!(natural <= depth, "a subtree deeper than its tree");
    let mut top = top_digest(leaves, fan_in);
    for _ in natural..depth {
        top = node_digest(&top.repeat(fan_in)).to_vec();
    }
    top
}

/// The public values of the last joining node over the subtree tops, in shape order.
pub fn joined_top(tops: &[Vec<BabyBear>], fan_in: usize) -> Vec<BabyBear> {
    assert!(tops.len() > 1 && fan_in > 1, "joining needs two shapes");
    let mut level: Vec<Vec<BabyBear>> = tops.to_vec();
    loop {
        level = level.chunks(fan_in).map(|g| g.iter().flat_map(|v| tagged_digest(MIX_TAG, v)).collect()).collect();
        if level.len() == 1 {
            return level.pop().unwrap();
        }
    }
}

/// Joining nodes per level over `shapes` subtree tops.
pub fn joining_levels(shapes: usize, fan_in: usize) -> Vec<usize> {
    let mut out = Vec::new();
    let mut width = shapes;
    loop {
        width = width.div_ceil(fan_in);
        out.push(width);
        if width == 1 {
            return out;
        }
    }
}

/// The root keys of a chain whose trees mix shapes.
pub trait MixedKeys {
    fn fan_in(&self) -> usize;
    /// The deepest subtree with a key.
    fn max_depth(&self) -> usize;
    /// Number of shapes, at least two.
    fn shapes(&self) -> usize;
    /// The number of public values of a proof of `shape`.
    fn leaf_len(&self, shape: usize) -> usize;
    /// Public values of the dummy proof of `shape`.
    fn dummy(&self, shape: usize) -> &[BabyBear];
    /// Verifies `proof` under the root key of `depth` and returns its public values.
    fn verify(&self, depth: usize, proof: &[u8]) -> Result<Vec<BabyBear>, String>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MixedError {
    Empty,
    /// A proof of a shape the keys do not have.
    UnknownShape { index: usize, shape: usize },
    LeafLength { index: usize, len: usize },
    TooDeep { depth: usize, max: usize },
    Proof(String),
    Statement,
}

/// The depth and public values of the root over `leaves`, `(shape, public values)` in block
/// order.
pub fn mixed_statement<K: MixedKeys + ?Sized, V: AsRef<[BabyBear]>>(keys: &K, leaves: &[(usize, V)]) -> Result<(usize, Vec<BabyBear>), MixedError> {
    if leaves.is_empty() {
        return Err(MixedError::Empty);
    }
    let fan_in = keys.fan_in();
    let mut groups: Vec<Vec<&[BabyBear]>> = vec![Vec::new(); keys.shapes()];
    for (index, (shape, v)) in leaves.iter().enumerate() {
        let group = groups.get_mut(*shape).ok_or(MixedError::UnknownShape { index, shape: *shape })?;
        if v.as_ref().len() != keys.leaf_len(*shape) {
            return Err(MixedError::LeafLength { index, len: v.as_ref().len() });
        }
        group.push(v.as_ref());
    }
    let depth = groups.iter().filter(|g| !g.is_empty()).map(|g| tree_depth(g.len(), fan_in)).max().unwrap_or(0);
    if depth > keys.max_depth() {
        return Err(MixedError::TooDeep { depth, max: keys.max_depth() });
    }
    let tops: Vec<Vec<BabyBear>> = groups
        .iter()
        .enumerate()
        .map(|(s, g)| if g.is_empty() { lifted_top(&[keys.dummy(s)], fan_in, depth) } else { lifted_top(g, fan_in, depth) })
        .collect();
    Ok((depth, root_values(leaves.len(), &joined_top(&tops, fan_in))))
}

/// Verifies a root `proof` over proofs of several shapes with the public values `leaves`,
/// `(shape, values)` in block order.
pub fn verify_mixed_root<K: MixedKeys + ?Sized, V: AsRef<[BabyBear]>>(keys: &K, leaves: &[(usize, V)], proof: &[u8]) -> Result<(), MixedError> {
    let (depth, expect) = mixed_statement(keys, leaves)?;
    let public = keys.verify(depth, proof).map_err(MixedError::Proof)?;
    if public != expect {
        return Err(MixedError::Statement);
    }
    Ok(())
}
