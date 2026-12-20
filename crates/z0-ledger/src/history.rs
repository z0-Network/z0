//! Block history: a Merkle mountain range over the ids of the active chain, heights 0 to the
//! tip in order, so any block can be proven to a later state commitment with a short path.
//!
//! Nodes are kept in append order (a parent right after its right child). A leaf is
//! `hash(leaf tag, id)`, a parent `hash(node tag, left, right)`, and the root of `n` leaves
//! `hash(root tag, n, peaks from the highest)`. The nodes of the archived heights are in the
//! archive (`history.col`); memory keeps the rest and the current peaks.

use z0_relation::Digest64;

use crate::{hash, BlockId};

const LEAF: &[u8] = b"z0.ledger.history.leaf.v1";
const NODE: &[u8] = b"z0.ledger.history.node.v1";
const ROOT: &[u8] = b"z0.ledger.history.root.v1";

/// Nodes of a range with `leaves` leaves.
pub fn mmr_size(leaves: u64) -> u64 {
    2 * leaves - u64::from(leaves.count_ones())
}

pub fn leaf_hash(id: &BlockId) -> Digest64 {
    hash(LEAF, &[id])
}

fn node_hash(left: &Digest64, right: &Digest64) -> Digest64 {
    hash(NODE, &[left, right])
}

/// The root of `leaves` leaves with these peaks (highest first).
pub fn bag(leaves: u64, peaks: &[Digest64]) -> Digest64 {
    let n = leaves.to_be_bytes();
    let mut fields: Vec<&[u8]> = vec![&n];
    fields.extend(peaks.iter().map(|p| &p[..]));
    hash(ROOT, &fields)
}

/// Position and height of each peak of `leaves` leaves, highest first.
fn peaks_of(leaves: u64) -> Vec<(u64, u32)> {
    let mut out = Vec::new();
    let mut offset = 0;
    for k in (0..64).rev() {
        if leaves >> k & 1 == 1 {
            let size = (1u64 << (k + 1)) - 1;
            out.push((offset + size - 1, k));
            offset += size;
        }
    }
    out
}

/// Positions of the peaks of `leaves` leaves, highest first.
pub(crate) fn peak_nodes(leaves: u64) -> Vec<u64> {
    peaks_of(leaves).into_iter().map(|(pos, _)| pos).collect()
}

/// A block id's path to a history root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryProof {
    /// Height of the block (its leaf index).
    pub index: u64,
    /// Leaves of the root: blocks 0 to `leaves - 1`.
    pub leaves: u64,
    /// Siblings from the leaf up to its peak.
    pub siblings: Vec<Digest64>,
    /// Every peak of the range, highest first.
    pub peaks: Vec<Digest64>,
}

impl HistoryProof {
    /// The root this proof gives for `id`; `None` if the proof is malformed.
    pub fn root_for(&self, id: &BlockId) -> Option<Digest64> {
        if self.index >= self.leaves {
            return None;
        }
        let peaks = peaks_of(self.leaves);
        if peaks.len() != self.peaks.len() {
            return None;
        }
        let (mut first, mut which) = (0u64, None);
        for (i, (_, k)) in peaks.iter().enumerate() {
            let count = 1u64 << k;
            if self.index < first + count {
                which = Some((i, *k, self.index - first));
                break;
            }
            first += count;
        }
        let (i, k, mut local) = which?;
        if self.siblings.len() != k as usize {
            return None;
        }
        let mut at = leaf_hash(id);
        for s in &self.siblings {
            at = if local & 1 == 0 { node_hash(&at, s) } else { node_hash(s, &at) };
            local >>= 1;
        }
        (at == self.peaks[i]).then(|| bag(self.leaves, &self.peaks))
    }
}

/// The range over the active chain: nodes from position `offset` on, and the peaks.
#[derive(Clone, Debug, Default)]
pub(crate) struct History {
    pub(crate) leaves: u64,
    pub(crate) offset: u64,
    pub(crate) nodes: Vec<Digest64>,
    peaks: Vec<Digest64>,
}

impl History {
    pub(crate) fn new(genesis: &BlockId) -> Self {
        let mut h = Self::default();
        h.push(genesis);
        h
    }

    /// Start after `leaves` leaves whose nodes are all elsewhere (the archive), with their peaks.
    pub(crate) fn resume(leaves: u64, peaks: Vec<Digest64>) -> Self {
        Self { leaves, offset: mmr_size(leaves), nodes: Vec::new(), peaks }
    }

    pub(crate) fn root(&self) -> Digest64 {
        bag(self.leaves, &self.peaks)
    }

    pub(crate) fn push(&mut self, id: &BlockId) {
        let mut at = leaf_hash(id);
        self.nodes.push(at);
        let mut carry = self.leaves;
        while carry & 1 == 1 {
            let left = self.peaks.pop().expect("a peak for every set bit");
            at = node_hash(&left, &at);
            self.nodes.push(at);
            carry >>= 1;
        }
        self.peaks.push(at);
        self.leaves += 1;
    }

    /// Node at `pos`, from memory or through `stored` below `offset`.
    fn node(&self, pos: u64, stored: &dyn Fn(u64) -> Option<Digest64>) -> Option<Digest64> {
        if pos < self.offset {
            return stored(pos);
        }
        self.nodes.get(usize::try_from(pos - self.offset).ok()?).copied()
    }

    /// Peaks of the first `leaves` leaves (at most the current count).
    pub(crate) fn peaks_at(&self, leaves: u64, stored: &dyn Fn(u64) -> Option<Digest64>) -> Option<Vec<Digest64>> {
        if leaves > self.leaves {
            return None;
        }
        if leaves == self.leaves {
            return Some(self.peaks.clone());
        }
        peaks_of(leaves).into_iter().map(|(pos, _)| self.node(pos, stored)).collect()
    }

    pub(crate) fn root_at(&self, leaves: u64, stored: &dyn Fn(u64) -> Option<Digest64>) -> Option<Digest64> {
        Some(bag(leaves, &self.peaks_at(leaves, stored)?))
    }

    /// Drop the leaves from `leaves` on. Nodes below `offset` are never dropped.
    pub(crate) fn truncate(&mut self, leaves: u64, stored: &dyn Fn(u64) -> Option<Digest64>) -> Option<()> {
        if leaves >= self.leaves {
            return Some(());
        }
        let size = mmr_size(leaves);
        if size < self.offset {
            return None;
        }
        let peaks = peaks_of(leaves).into_iter().map(|(pos, _)| self.node(pos, stored)).collect::<Option<Vec<_>>>()?;
        self.nodes.truncate((size - self.offset) as usize);
        self.peaks = peaks;
        self.leaves = leaves;
        Some(())
    }

    /// Take the nodes of the first `leaves` leaves out of memory (to be archived).
    pub(crate) fn take_below(&mut self, leaves: u64) -> Vec<Digest64> {
        let size = mmr_size(leaves.min(self.leaves));
        if size <= self.offset {
            return Vec::new();
        }
        let n = (size - self.offset) as usize;
        self.offset = size;
        self.nodes.drain(..n).collect()
    }

    /// Path of leaf `index` to the root of the first `leaves` leaves.
    pub(crate) fn proof(&self, index: u64, leaves: u64, stored: &dyn Fn(u64) -> Option<Digest64>) -> Option<HistoryProof> {
        if index >= leaves || leaves > self.leaves {
            return None;
        }
        let mut offset = 0u64;
        let mut first = 0u64;
        for (_, k) in peaks_of(leaves) {
            let count = 1u64 << k;
            if index >= first + count {
                offset += (1u64 << (k + 1)) - 1;
                first += count;
                continue;
            }
            let mut siblings = Vec::with_capacity(k as usize);
            let (mut o, mut h, mut local) = (offset, k, index - first);
            while h > 0 {
                let half = (1u64 << h) - 1;
                let child = 1u64 << (h - 1);
                if local < child {
                    siblings.push(self.node(o + 2 * half - 1, stored)?);
                } else {
                    siblings.push(self.node(o + half - 1, stored)?);
                    o += half;
                    local -= child;
                }
                h -= 1;
            }
            siblings.reverse();
            return Some(HistoryProof { index, leaves, siblings, peaks: self.peaks_at(leaves, stored)? });
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(i: u64) -> BlockId {
        let mut b = [0u8; 64];
        b[..8].copy_from_slice(&i.to_le_bytes());
        b
    }

    fn none(_: u64) -> Option<Digest64> {
        None
    }

    #[test]
    fn every_block_proves_to_every_later_root() {
        let mut h = History::new(&id(0));
        for i in 1..40 {
            h.push(&id(i));
        }
        assert_eq!(h.nodes.len() as u64, mmr_size(40));
        for leaves in 1..=40 {
            let root = h.root_at(leaves, &none).unwrap();
            for i in 0..leaves {
                let p = h.proof(i, leaves, &none).unwrap();
                assert_eq!(p.root_for(&id(i)), Some(root), "leaf {i} of {leaves}");
                assert_eq!(p.root_for(&id(i + 1)), None);
            }
        }
    }

    #[test]
    fn a_forged_path_proves_nothing() {
        let mut h = History::new(&id(0));
        for i in 1..13 {
            h.push(&id(i));
        }
        let root = h.root();
        let p = h.proof(5, 13, &none).unwrap();
        let mut bad = p.clone();
        bad.siblings[1][0] ^= 1;
        assert_ne!(bad.root_for(&id(5)), Some(root));
        let mut moved = p.clone();
        moved.index = 4;
        assert_ne!(moved.root_for(&id(5)), Some(root));
        let mut short = p;
        short.siblings.pop();
        assert_eq!(short.root_for(&id(5)), None);
    }

    #[test]
    fn truncating_gives_back_the_earlier_range() {
        let mut h = History::new(&id(0));
        let mut roots = vec![h.root()];
        for i in 1..33 {
            h.push(&id(i));
            roots.push(h.root());
        }
        for leaves in (1..33).rev() {
            h.truncate(leaves, &none).unwrap();
            assert_eq!(h.root(), roots[leaves as usize - 1]);
        }
        h.push(&id(7));
        assert_ne!(h.root(), roots[1]);
    }

    #[test]
    fn archived_nodes_are_read_back_for_old_peaks_and_paths() {
        let mut h = History::new(&id(0));
        for i in 1..20 {
            h.push(&id(i));
        }
        let all = h.clone();
        let disk = h.take_below(16);
        assert_eq!(disk.len() as u64, mmr_size(16));
        let stored = |pos: u64| disk.get(pos as usize).copied();
        assert_eq!(h.root(), all.root());
        assert_eq!(h.root_at(9, &stored), all.root_at(9, &none));
        assert_eq!(h.proof(3, 19, &stored), all.proof(3, 19, &none));
        h.truncate(17, &stored).unwrap();
        assert_eq!(h.root(), all.root_at(17, &none).unwrap());
        assert!(h.truncate(15, &stored).is_none());
        let resumed = History::resume(16, all.peaks_at(16, &none).unwrap());
        assert_eq!(resumed.root(), all.root_at(16, &none).unwrap());
    }
}
