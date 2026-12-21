//! The hashing side of the WHIR verifier (M5 step 1, plan 13.14): what the native verifier does
//! per query and Merkle tree before the fold.
//!
//! For a query of a round and one tree, the native verifier hashes the `2^k` opened leaves of the
//! coset (the opened rows in the initial round, the opened codeword values later), compresses the
//! `2^k` leaf digests to the query digest (`tree_compress`) and checks the Merkle path from the
//! query digest at the query index to the tree's commitment. Here:
//!
//! * [`LeafHashAir`] hashes the leaves, offers the hashed data to the algebra (cells to the
//!   initial-round batching, codeword values to the fold AIR) and sends the leaf digests;
//! * [`NodeAir`] compresses pairs of digests, both inputs received by id;
//! * `merkle::MerklePathAir` receives the query digest and hashes the lower levels of its path;
//! * [`TopAir`] hashes the upper levels of every tree once for all queries (see below);
//! * [`CommitAir`] holds the commitments, bound to the transcript;
//! * [`BindAir`] matches every path's index with the sampled query index and the node the path
//!   reaches with an authenticated node of the tree.
//!
//! The top of a tree. With `q` queries into one tree, the upper `c = floor(log2 q)` levels hold
//! fewer distinct nodes than `q` paths visit, so they are hashed once: a path stops `c` levels
//! below the root, and [`TopAir`] has room for every node above (`min(2^j, q)` nodes in the
//! level `j` below the root). The link is the authentication bus `(tree, level, index, digest)`,
//! which reads "this digest is the node at this position of the committed tree":
//! * [`CommitAir`] offers the root, `(tree, depth, 0, commitment)`;
//! * a [`TopAir`] node takes its own statement and offers those of its two children (both are
//!   in the proof: on a path or a sibling of one), each as often as it is used;
//! * [`BindAir`] takes the statement of the node a path reaches.
//! A statement can only be taken if it was offered, levels only go down from the root and the
//! index doubles with every level, so every taken statement hashes up to the commitment at the
//! right position. Which nodes the queries share is witness (the indices), not shape: unused room
//! repeats a node of its level with both multiplicities zero.
//!
//! The union walk ([`HashPlan::union_at`]) takes this down to the query digests: [`TopAir`] holds
//! every level, there is no path AIR, and [`LeafBindAir`] takes `(tree, 0, index, digest)` for
//! the query digest at the sampled index. A level `j` below the root has room for
//! `min(2^j, queries)` nodes, so the room is the worst case of the union and fits every proof.
//!
//! Digest ids: a `(round, query, tree)` group `g` owns the ids `32 g + n` for the heap nodes
//! `n = 1 .. 2^(k+1) - 1` of its coset tree (leaves `2^k + j`, the query digest `n = 1`); the
//! multiplier is `2^(k+1)`.
//!
//! Salted leaves (`hiding-merkle`): the native leaf is `H(data || salt)` with one salt per query
//! and tree. A leaf shape has `salt` trailing elements that are absorbed like the data but offered
//! to no bus: the salt is a free hint of the prover, bound only through the digest.

use std::borrow::Borrow;

use openvm_stark_backend::{
    MerkleLeaf,
    air_builders::sub::SubAirBuilder,
    hasher::MerkleHasher,
    hasher_p24::p24_merkle_hasher,
    interaction::{BusIndex, InteractionBuilder},
    p3_air::{Air, BaseAir, BaseAirWithPublicValues, PairBuilder},
    p3_field::PrimeCharacteristicRing,
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    p3_symmetric::Permutation,
    PartitionedBaseAir,
};
use p3_baby_bear::{default_babybear_poseidon2_24, BabyBear, GenericPoseidon2LinearLayersBabyBear};
use p3_poseidon2_air::{generate_trace_rows, Poseidon2Air};

use crate::{
    ef10::D,
    merkle::{Digest, MerklePath, NODE_TAG},
    poseidon2_24::{constants, output, P24Cols, P24Sub, BLOCK, DIGEST, P24_COLS, RATE, SBOX_REGISTERS, WIDTH},
};

/// The previous row's block (for messages that span two rows).
pub const PREV: usize = BLOCK + RATE;
/// Main width of [`LeafHashAir`] and [`NodeAir`].
pub const HASH_WIDTH: usize = PREV + RATE;

fn hash_rows(inputs: Vec<[BabyBear; WIDTH]>, extra: Vec<[BabyBear; 2 * RATE]>, rows: usize) -> RowMajorMatrix<BabyBear> {
    assert!(inputs.len() <= rows, "hash trace: more permutations than rows");
    let (mut inputs, mut extra) = (inputs, extra);
    inputs.resize(rows, [BabyBear::ZERO; WIDTH]);
    extra.resize(rows, [BabyBear::ZERO; 2 * RATE]);
    let p24 = generate_trace_rows::<BabyBear, GenericPoseidon2LinearLayersBabyBear, WIDTH, 7, SBOX_REGISTERS, 4, 21>(inputs, &constants(), 0);
    let mut values = Vec::with_capacity(rows * HASH_WIDTH);
    for (r, e) in extra.iter().enumerate() {
        values.extend_from_slice(&p24.row_slice(r).unwrap());
        values.extend_from_slice(e);
    }
    RowMajorMatrix::new(values, HASH_WIDTH)
}

// ---------------------------------------------------------------------------------------------
// Leaf hashing.
// ---------------------------------------------------------------------------------------------

/// What a leaf hashes, and where the hashed data goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafKind {
    /// Opened cells of the initial round, rows of the coset from row `j` on: data element `e`
    /// goes to the cell bus as `(query, tree, j * len + e, cell)`. The third field is the cell's
    /// position in the coset in opening order (`row * width + column`): a leaf of one row has
    /// `len = width`, a leaf of the whole coset (coset leaves) has `j = 0`.
    Cells { query: usize, j: usize, tree: usize },
    /// Opened codeword values of a later round (10 coefficients each), from value `j` on: value
    /// `i` of the leaf goes to the value bus as `(round, query, j + i, value[10])`.
    Value { round: usize, query: usize, j: usize },
}

/// One leaf: its kind, the number of hashed data elements, the number of salt elements absorbed
/// after them and the id of its digest.
#[derive(Clone, Copy, Debug)]
pub struct LeafShape {
    pub kind: LeafKind,
    pub len: usize,
    pub salt: usize,
    pub digest_id: usize,
}

const PL_FIRST: usize = 0;
const PL_CONT: usize = 1;
const PL_MASK: usize = 2;
/// Rate position holds a cell that goes to the cell bus.
const PL_CELL: usize = PL_MASK + RATE;
/// `(query, j, tree)` of a cell leaf, `(round, query, j)` of a value leaf.
const PL_A: usize = PL_CELL + RATE;
/// Column of the row's first cell.
const PL_C0: usize = PL_A + 3;
/// The row completes a codeword value that began at position `2 t` of the previous block
/// (selector `t`). A value takes 10 positions and a block 8, so a row completes at most one.
const PL_VALUE: usize = PL_C0 + 1;
const VALUE_SHIFTS: usize = RATE / 2;
/// Last row of a leaf.
const PL_DIGEST: usize = PL_VALUE + VALUE_SHIFTS;
const PL_DIGEST_ID: usize = PL_DIGEST + 1;
/// Preprocessed width of [`LeafHashAir`].
pub const LEAF_PREP_WIDTH: usize = PL_DIGEST_ID + 1;

impl LeafShape {
    /// The cell bus messages of the leaf, `(query, tree, position, cell)`, for its hashed input.
    pub fn cell_messages(&self, input: &[BabyBear]) -> Vec<(usize, usize, usize, BabyBear)> {
        match self.kind {
            LeafKind::Cells { query, j, tree } => (0..self.len).map(|e| (query, tree, j * self.len + e, input[e])).collect(),
            LeafKind::Value { .. } => Vec::new(),
        }
    }

    /// The value bus messages of the leaf, `(round, query, j, value[10])`, for its hashed input.
    pub fn value_messages(&self, input: &[BabyBear]) -> Vec<(usize, usize, usize, [BabyBear; D])> {
        match self.kind {
            LeafKind::Cells { .. } => Vec::new(),
            LeafKind::Value { round, query, j } => input[..self.len]
                .chunks_exact(D)
                .enumerate()
                .map(|(i, v)| (round, query, j + i, core::array::from_fn(|k| v[k])))
                .collect(),
        }
    }
}

/// Rows the leaves need.
pub fn leaf_rows(shapes: &[LeafShape]) -> usize {
    shapes.iter().map(|s| (s.len + s.salt).div_ceil(RATE)).sum()
}

/// Leaf hashing (the native `hash_slice`: the Poseidon2-24 sponge with tag 0), one row per
/// permutation.
///
/// Buses (all sent): cell bus `(query, tree, position, cell)` per hashed cell; value bus
/// `(round, query, j, value[10])` per hashed codeword value; digest bus `(id, digest[16])`.
/// A leaf is one opened row or value, or with coset leaves a whole opened coset; the salt of
/// a hiding tree is absorbed after the data and goes to no bus.
pub struct LeafHashAir {
    perm: P24Sub,
    cell_bus: BusIndex,
    value_bus: BusIndex,
    digest_bus: BusIndex,
    prep: RowMajorMatrix<BabyBear>,
}

impl LeafHashAir {
    pub fn new(cell_bus: BusIndex, value_bus: BusIndex, digest_bus: BusIndex, shapes: &[LeafShape], log_rows: usize) -> Self {
        let rows = 1usize << log_rows;
        assert!(leaf_rows(shapes) <= rows, "leaf hash AIR: more permutations than rows");
        let mut prep = vec![BabyBear::ZERO; rows * LEAF_PREP_WIDTH];
        let mut row = 0;
        for s in shapes {
            assert!(s.len > 0);
            let (ids, cells) = match s.kind {
                LeafKind::Cells { query, j, tree } => ([query, j, tree], true),
                LeafKind::Value { round, query, j } => {
                    assert_eq!(s.len % D, 0, "a value leaf hashes whole extension elements");
                    ([round, query, j], false)
                }
            };
            let total = s.len + s.salt;
            let blocks = total.div_ceil(RATE);
            for b in 0..blocks {
                let p = &mut prep[row * LEAF_PREP_WIDTH..(row + 1) * LEAF_PREP_WIDTH];
                p[PL_FIRST] = BabyBear::from_bool(b == 0);
                p[PL_CONT] = BabyBear::from_bool(b > 0);
                for i in 0..RATE.min(total - b * RATE) {
                    p[PL_MASK + i] = BabyBear::ONE;
                    p[PL_CELL + i] = BabyBear::from_bool(cells && b * RATE + i < s.len);
                }
                for (i, &id) in ids.iter().enumerate() {
                    p[PL_A + i] = BabyBear::from_usize(id);
                }
                if cells {
                    p[PL_C0] = BabyBear::from_usize(ids[1] * s.len + b * RATE);
                } else if let Some(i) = (0..s.len / D).find(|i| i * D / RATE + 1 == b) {
                    // Value `i` begins in the previous block and ends in this one.
                    p[PL_A + 2] = BabyBear::from_usize(ids[2] + i);
                    p[PL_VALUE + (i * D % RATE) / 2] = BabyBear::ONE;
                }
                if b == blocks - 1 {
                    p[PL_DIGEST] = BabyBear::ONE;
                    p[PL_DIGEST_ID] = BabyBear::from_usize(s.digest_id);
                }
                row += 1;
            }
        }
        Self {
            perm: P24Sub(Poseidon2Air::new(constants())),
            cell_bus,
            value_bus,
            digest_bus,
            prep: RowMajorMatrix::new(prep, LEAF_PREP_WIDTH),
        }
    }
}

impl BaseAirWithPublicValues<BabyBear> for LeafHashAir {}
impl PartitionedBaseAir<BabyBear> for LeafHashAir {}
impl BaseAir<BabyBear> for LeafHashAir {
    fn width(&self) -> usize {
        HASH_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for LeafHashAir {
    fn eval(&self, builder: &mut AB) {
        {
            let mut sub = SubAirBuilder::<AB, P24Sub, AB::Var>::new(builder, 0..P24_COLS);
            self.perm.eval(&mut sub);
        }
        let prep = builder.preprocessed();
        let (pl, pn) = (prep.row_slice(0).unwrap(), prep.row_slice(1).unwrap());
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let pn: Vec<AB::Expr> = pn.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let (lr, nr) = (main.row_slice(0).unwrap(), main.row_slice(1).unwrap());
        let local: &[AB::Var] = &lr;
        let next: &[AB::Var] = &nr;
        let lc: &P24Cols<AB::Var> = local[..P24_COLS].borrow();
        let nc: &P24Cols<AB::Var> = next[..P24_COLS].borrow();

        // First row of a leaf: the masked block over the zero state (leaf tag 0).
        for i in 0..WIDTH {
            let expected: AB::Expr =
                if i < RATE { p[PL_MASK + i].clone() * local[BLOCK + i].into() } else { AB::Expr::ZERO };
            builder.assert_zero(p[PL_FIRST].clone() * (lc.inputs[i].into() - expected));
        }
        // Continuation rows (the first row of the trace is never one): absorbed positions take the
        // block, the others carry the previous output; `prev` is the previous block.
        for i in 0..WIDTH {
            let carried: AB::Expr = output(lc, i).into();
            let expected: AB::Expr = if i < RATE {
                let m = pn[PL_MASK + i].clone();
                m.clone() * next[BLOCK + i].into() + (AB::Expr::ONE - m) * carried
            } else {
                carried
            };
            builder.assert_zero(pn[PL_CONT].clone() * (nc.inputs[i].into() - expected));
        }
        for i in 0..RATE {
            builder.assert_zero(pn[PL_CONT].clone() * (next[PREV + i].into() - local[BLOCK + i].into()));
        }

        let ids = [p[PL_A].clone(), p[PL_A + 1].clone(), p[PL_A + 2].clone()];
        for i in 0..RATE {
            let cell = vec![ids[0].clone(), ids[2].clone(), p[PL_C0].clone() + AB::Expr::from_usize(i), local[BLOCK + i].into()];
            builder.push_interaction(self.cell_bus, cell, p[PL_CELL + i].clone(), 1);
        }
        // The completed value: its 10 positions start at `2 t` of the previous block.
        let mut value = ids.to_vec();
        let mut completes = AB::Expr::ZERO;
        for t in 0..VALUE_SHIFTS {
            completes += p[PL_VALUE + t].clone();
        }
        for k in 0..D {
            let mut coeff = AB::Expr::ZERO;
            for t in 0..VALUE_SHIFTS {
                let at = 2 * t + k;
                let x: AB::Expr = if at < RATE { local[PREV + at].into() } else { local[BLOCK + at - RATE].into() };
                coeff += p[PL_VALUE + t].clone() * x;
            }
            value.push(coeff);
        }
        builder.push_interaction(self.value_bus, value, completes, 1);
        let mut digest = vec![p[PL_DIGEST_ID].clone()];
        digest.extend((0..DIGEST).map(|i| output(lc, i).into()));
        builder.push_interaction(self.digest_bus, digest, p[PL_DIGEST].clone(), 1);
    }
}

/// Main trace of [`LeafHashAir`] for the leaf inputs (lengths as in the shapes), and the digests.
pub fn leaf_hash_trace(inputs: &[Vec<BabyBear>], log_rows: usize) -> (RowMajorMatrix<BabyBear>, Vec<Digest>) {
    let perm = default_babybear_poseidon2_24();
    let mut states = Vec::new();
    let mut extra = Vec::new();
    let mut digests = Vec::with_capacity(inputs.len());
    for input in inputs {
        let mut state = [BabyBear::ZERO; WIDTH];
        let mut prev = [BabyBear::ZERO; RATE];
        for (b, chunk) in input.chunks(RATE).enumerate() {
            let mut e = [BabyBear::ZERO; 2 * RATE];
            e[..chunk.len()].copy_from_slice(chunk);
            if b > 0 {
                e[RATE..].copy_from_slice(&prev);
            }
            state[..chunk.len()].copy_from_slice(chunk);
            states.push(state);
            extra.push(e);
            prev.copy_from_slice(&e[..RATE]);
            perm.permute_mut(&mut state);
        }
        digests.push(core::array::from_fn(|i| state[i]));
    }
    (hash_rows(states, extra, 1 << log_rows), digests)
}

// ---------------------------------------------------------------------------------------------
// Node compression with both inputs bound.
// ---------------------------------------------------------------------------------------------

/// Permutations per node.
pub const ROWS_PER_NODE: usize = 4;

const PN_POS: usize = 0;
const PN_LEFT: usize = ROWS_PER_NODE;
const PN_RIGHT: usize = PN_LEFT + 1;
const PN_OUT: usize = PN_LEFT + 2;
/// Preprocessed width of [`NodeAir`].
pub const NODE_PREP_WIDTH: usize = PN_OUT + 1;

/// Node compression (the native `compress`: the tagged sponge over `left || right`), four rows
/// per node. On the digest bus it receives `(left id, left[16])` and `(right id, right[16])` and
/// sends `(out id, digest[16])`.
pub struct NodeAir {
    perm: P24Sub,
    digest_bus: BusIndex,
    prep: RowMajorMatrix<BabyBear>,
}

impl NodeAir {
    /// `nodes`: `(left id, right id, out id)` per node.
    pub fn new(digest_bus: BusIndex, nodes: &[(usize, usize, usize)], log_rows: usize) -> Self {
        let rows = 1usize << log_rows;
        assert!(nodes.len() * ROWS_PER_NODE <= rows, "node AIR: more permutations than rows");
        let mut prep = vec![BabyBear::ZERO; rows * NODE_PREP_WIDTH];
        for (n, &(left, right, out)) in nodes.iter().enumerate() {
            for pos in 0..ROWS_PER_NODE {
                let r = n * ROWS_PER_NODE + pos;
                let p = &mut prep[r * NODE_PREP_WIDTH..(r + 1) * NODE_PREP_WIDTH];
                p[PN_POS + pos] = BabyBear::ONE;
                p[PN_LEFT] = BabyBear::from_usize(left);
                p[PN_RIGHT] = BabyBear::from_usize(right);
                p[PN_OUT] = BabyBear::from_usize(out);
            }
        }
        Self { perm: P24Sub(Poseidon2Air::new(constants())), digest_bus, prep: RowMajorMatrix::new(prep, NODE_PREP_WIDTH) }
    }
}

impl BaseAirWithPublicValues<BabyBear> for NodeAir {}
impl PartitionedBaseAir<BabyBear> for NodeAir {}
impl BaseAir<BabyBear> for NodeAir {
    fn width(&self) -> usize {
        HASH_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for NodeAir {
    fn eval(&self, builder: &mut AB) {
        {
            let mut sub = SubAirBuilder::<AB, P24Sub, AB::Var>::new(builder, 0..P24_COLS);
            self.perm.eval(&mut sub);
        }
        let prep = builder.preprocessed();
        let (pl, pn) = (prep.row_slice(0).unwrap(), prep.row_slice(1).unwrap());
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let pn: Vec<AB::Expr> = pn.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let (lr, nr) = (main.row_slice(0).unwrap(), main.row_slice(1).unwrap());
        let local: &[AB::Var] = &lr;
        let next: &[AB::Var] = &nr;
        let (child, digest, _) = eval_compress(builder, local, next, &p[PN_POS..PN_POS + ROWS_PER_NODE], &pn[PN_POS..PN_POS + ROWS_PER_NODE]);
        let mut left = vec![p[PN_LEFT].clone()];
        left.extend(child.iter().cloned());
        builder.push_interaction(self.digest_bus, left, -p[PN_POS + 1].clone(), 1);
        let mut right = vec![p[PN_RIGHT].clone()];
        right.extend(child);
        builder.push_interaction(self.digest_bus, right, -p[PN_POS + 3].clone(), 1);
        let mut out = vec![p[PN_OUT].clone()];
        out.extend(digest);
        builder.push_interaction(self.digest_bus, out, p[PN_POS + 3].clone(), 1);
    }
}

/// The constraints of one node compression over four rows, given the rows' position flags
/// (`pos`, and `next_pos` on the next row). The permutation itself is constrained by the caller.
/// Returns the child digest read on rows 1 (left) and 3 (right), `prev || block`, the digest
/// (the output of row 3) and the flag "the next row continues this row's node".
fn eval_compress<AB: InteractionBuilder<F = BabyBear>>(
    builder: &mut AB,
    local: &[AB::Var],
    next: &[AB::Var],
    pos: &[AB::Expr],
    next_pos: &[AB::Expr],
) -> (Vec<AB::Expr>, Vec<AB::Expr>, AB::Expr) {
    let lc: &P24Cols<AB::Var> = local[..P24_COLS].borrow();
    let nc: &P24Cols<AB::Var> = next[..P24_COLS].borrow();
    let next_cont: AB::Expr = next_pos[1..].iter().cloned().sum();
    for i in 0..WIDTH {
        let expected: AB::Expr = if i < RATE {
            local[BLOCK + i].into()
        } else if i == WIDTH - 1 {
            AB::Expr::from_u32(NODE_TAG)
        } else {
            AB::Expr::ZERO
        };
        builder.assert_zero(pos[0].clone() * (lc.inputs[i].into() - expected));
    }
    // Rows 1..3 (never the first row of the trace) absorb a full block over the previous
    // output; `prev` is the previous block.
    for i in 0..WIDTH {
        let expected: AB::Expr = if i < RATE { next[BLOCK + i].into() } else { output(lc, i).into() };
        builder.assert_zero(next_cont.clone() * (nc.inputs[i].into() - expected));
    }
    for i in 0..RATE {
        builder.assert_zero(next_cont.clone() * (next[PREV + i].into() - local[BLOCK + i].into()));
    }
    let child = (0..RATE).map(|i| local[PREV + i].into()).chain((0..RATE).map(|i| local[BLOCK + i].into())).collect();
    let digest = (0..DIGEST).map(|i| output(lc, i).into()).collect();
    (child, digest, next_cont)
}

/// Main trace of [`NodeAir`] for `(left, right)` per node, and the digests.
pub fn node_trace(nodes: &[(Digest, Digest)], log_rows: usize) -> (RowMajorMatrix<BabyBear>, Vec<Digest>) {
    let perm = default_babybear_poseidon2_24();
    let mut states = Vec::with_capacity(nodes.len() * ROWS_PER_NODE);
    let mut extra = Vec::with_capacity(nodes.len() * ROWS_PER_NODE);
    let mut digests = Vec::with_capacity(nodes.len());
    for (left, right) in nodes {
        let mut state = [BabyBear::ZERO; WIDTH];
        state[WIDTH - 1] = BabyBear::from_u32(NODE_TAG);
        let mut prev = [BabyBear::ZERO; RATE];
        for (b, block) in [&left[..RATE], &left[RATE..], &right[..RATE], &right[RATE..]].into_iter().enumerate() {
            let mut e = [BabyBear::ZERO; 2 * RATE];
            e[..RATE].copy_from_slice(block);
            if b > 0 {
                e[RATE..].copy_from_slice(&prev);
            }
            state[..RATE].copy_from_slice(block);
            states.push(state);
            extra.push(e);
            prev.copy_from_slice(block);
            perm.permute_mut(&mut state);
        }
        digests.push(core::array::from_fn(|i| state[i]));
    }
    (hash_rows(states, extra, 1 << log_rows), digests)
}

// ---------------------------------------------------------------------------------------------
// The top of the trees.
// ---------------------------------------------------------------------------------------------

const T_IDX: usize = HASH_WIDTH;
const T_LEFT: usize = HASH_WIDTH + 1;
const T_RIGHT: usize = HASH_WIDTH + 2;
/// Main width of [`TopAir`]: the hash columns, the node's index in its level and how often each
/// child's statement is taken.
pub const TOP_WIDTH: usize = HASH_WIDTH + 3;

const PT_POS: usize = 0;
const PT_TREE: usize = ROWS_PER_NODE;
const PT_LEVEL: usize = PT_TREE + 1;
/// Preprocessed width of [`TopAir`].
pub const TOP_PREP_WIDTH: usize = PT_LEVEL + 1;

/// The upper levels of the trees, four rows per node (see the module documentation). A node of
/// `(tree, level)` with index `idx` takes `(tree, level, idx, digest)` from the authentication
/// bus and offers `(tree, level - 1, 2 idx, left)` and `(tree, level - 1, 2 idx + 1, right)`,
/// with witness multiplicities.
pub struct TopAir {
    perm: P24Sub,
    auth_bus: BusIndex,
    prep: RowMajorMatrix<BabyBear>,
}

impl TopAir {
    /// `nodes`: `(tree, level)` per node, the level being the node's own (its children are one
    /// level below; level 0 is the query digest).
    pub fn new(auth_bus: BusIndex, nodes: &[(usize, usize)], log_rows: usize) -> Self {
        let rows = 1usize << log_rows;
        assert!(nodes.len() * ROWS_PER_NODE <= rows, "top AIR: more permutations than rows");
        let mut prep = vec![BabyBear::ZERO; rows * TOP_PREP_WIDTH];
        for (n, &(tree, level)) in nodes.iter().enumerate() {
            assert!(level > 0);
            for pos in 0..ROWS_PER_NODE {
                let r = n * ROWS_PER_NODE + pos;
                let p = &mut prep[r * TOP_PREP_WIDTH..(r + 1) * TOP_PREP_WIDTH];
                p[PT_POS + pos] = BabyBear::ONE;
                p[PT_TREE] = BabyBear::from_usize(tree);
                p[PT_LEVEL] = BabyBear::from_usize(level);
            }
        }
        Self { perm: P24Sub(Poseidon2Air::new(constants())), auth_bus, prep: RowMajorMatrix::new(prep, TOP_PREP_WIDTH) }
    }
}

impl BaseAirWithPublicValues<BabyBear> for TopAir {}
impl PartitionedBaseAir<BabyBear> for TopAir {}
impl BaseAir<BabyBear> for TopAir {
    fn width(&self) -> usize {
        TOP_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for TopAir {
    fn eval(&self, builder: &mut AB) {
        {
            let mut sub = SubAirBuilder::<AB, P24Sub, AB::Var>::new(builder, 0..P24_COLS);
            self.perm.eval(&mut sub);
        }
        let prep = builder.preprocessed();
        let (pl, pn) = (prep.row_slice(0).unwrap(), prep.row_slice(1).unwrap());
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let pn: Vec<AB::Expr> = pn.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let (lr, nr) = (main.row_slice(0).unwrap(), main.row_slice(1).unwrap());
        let local: &[AB::Var] = &lr;
        let next: &[AB::Var] = &nr;
        let (child, digest, next_cont) = eval_compress(builder, local, next, &p[PT_POS..PT_POS + ROWS_PER_NODE], &pn[PT_POS..PT_POS + ROWS_PER_NODE]);
        // The index and the multiplicities belong to the node: constant over its rows.
        for c in [T_IDX, T_LEFT, T_RIGHT] {
            builder.assert_zero(next_cont.clone() * (next[c].into() - local[c].into()));
        }
        let (tree, level) = (p[PT_TREE].clone(), p[PT_LEVEL].clone());
        let idx: AB::Expr = local[T_IDX].into();
        let below = level.clone() - AB::Expr::ONE;
        let mut left = vec![tree.clone(), below.clone(), idx.clone().double()];
        left.extend(child.iter().cloned());
        builder.push_interaction(self.auth_bus, left, -(p[PT_POS + 1].clone() * local[T_LEFT]), 1);
        let mut right = vec![tree.clone(), below, idx.clone().double() + AB::Expr::ONE];
        right.extend(child);
        builder.push_interaction(self.auth_bus, right, -(p[PT_POS + 3].clone() * local[T_RIGHT]), 1);
        let mut own = vec![tree, level, idx];
        own.extend(digest);
        builder.push_interaction(self.auth_bus, own, p[PT_POS + 3].clone(), 1);
    }
}

/// One node of [`TopAir`]: its children, its index in its level and how often each child's
/// statement is taken.
#[derive(Clone, Copy, Debug)]
pub struct TopNode {
    pub left: Digest,
    pub right: Digest,
    pub idx: u32,
    pub left_uses: u32,
    pub right_uses: u32,
}

/// Main trace of [`TopAir`].
pub fn top_trace(nodes: &[TopNode], log_rows: usize) -> RowMajorMatrix<BabyBear> {
    let pairs: Vec<(Digest, Digest)> = nodes.iter().map(|n| (n.left, n.right)).collect();
    let (hash, _) = node_trace(&pairs, log_rows);
    let rows = 1usize << log_rows;
    let mut values = Vec::with_capacity(rows * TOP_WIDTH);
    for r in 0..rows {
        values.extend_from_slice(&hash.values[r * HASH_WIDTH..(r + 1) * HASH_WIDTH]);
        match nodes.get(r / ROWS_PER_NODE) {
            Some(n) => values.extend([n.idx, n.left_uses, n.right_uses].map(BabyBear::from_u32)),
            None => values.extend([BabyBear::ZERO; 3]),
        }
    }
    RowMajorMatrix::new(values, TOP_WIDTH)
}

// ---------------------------------------------------------------------------------------------
// Commitments and the binding of paths.
// ---------------------------------------------------------------------------------------------

/// The commitments of the trees the queries open: one row per tree, the root looked up from the
/// transcript (16 positions from `t_commit[tree]`) and offered as `(tree, depth, 0, root[16])` on
/// the authentication bus, `lookups[tree]` times.
pub struct CommitAir {
    transcript_bus: BusIndex,
    auth_bus: BusIndex,
    prep: RowMajorMatrix<BabyBear>,
}

impl CommitAir {
    /// `depths[tree]`: the levels between the query digest and the root.
    pub fn new(transcript_bus: BusIndex, auth_bus: BusIndex, t_commit: &[usize], lookups: &[usize], depths: &[usize]) -> Self {
        Self::new_at(transcript_bus, auth_bus, t_commit, lookups, depths, HashBase::default())
    }

    /// As [`Self::new`] for a circuit whose trees start at `base.tree` on the authentication bus.
    pub fn new_at(transcript_bus: BusIndex, auth_bus: BusIndex, t_commit: &[usize], lookups: &[usize], depths: &[usize], base: HashBase) -> Self {
        assert!(t_commit.len() == lookups.len() && t_commit.len() == depths.len());
        let rows = t_commit.len().next_power_of_two();
        let mut prep = vec![BabyBear::ZERO; rows * 5];
        for (tree, (&t, &k)) in t_commit.iter().zip(lookups).enumerate() {
            prep[tree * 5] = BabyBear::ONE;
            prep[tree * 5 + 1] = BabyBear::from_usize(base.tree + tree);
            prep[tree * 5 + 2] = BabyBear::from_usize(t);
            prep[tree * 5 + 3] = BabyBear::from_usize(k);
            prep[tree * 5 + 4] = BabyBear::from_usize(depths[tree]);
        }
        Self { transcript_bus, auth_bus, prep: RowMajorMatrix::new(prep, 5) }
    }
}

impl BaseAirWithPublicValues<BabyBear> for CommitAir {}
impl PartitionedBaseAir<BabyBear> for CommitAir {}
impl BaseAir<BabyBear> for CommitAir {
    fn width(&self) -> usize {
        DIGEST
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for CommitAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let pl = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let lr = main.row_slice(0).unwrap();
        let local: &[AB::Var] = &lr;
        for i in 0..DIGEST {
            builder.push_interaction(self.transcript_bus, [p[2].clone() + AB::Expr::from_usize(i), local[i].into()], p[0].clone(), 1);
        }
        let mut key = vec![p[1].clone(), p[4].clone(), AB::Expr::ZERO];
        key.extend((0..DIGEST).map(|i| local[i].into()));
        builder.push_interaction(self.auth_bus, key, -p[3].clone(), 0);
    }
}

/// Main trace of [`CommitAir`].
pub fn commit_trace(roots: &[Digest]) -> RowMajorMatrix<BabyBear> {
    let rows = roots.len().next_power_of_two();
    let mut values = vec![BabyBear::ZERO; rows * DIGEST];
    for (r, root) in roots.iter().enumerate() {
        values[r * DIGEST..(r + 1) * DIGEST].copy_from_slice(root);
    }
    RowMajorMatrix::new(values, DIGEST)
}

/// One path to bind: the query it belongs to, the tree it opens and the level it reaches (the
/// tree's depth, or less if [`TopAir`] hashes the levels above).
#[derive(Clone, Copy, Debug)]
pub struct PathBinding {
    pub round: usize,
    pub query: usize,
    /// Index into [`CommitAir`]'s trees.
    pub tree: usize,
    pub level: usize,
}

const B_LOW: usize = 0;
const B_HIGH: usize = 1;
const B_NODE: usize = 2;

/// One row per Merkle path: receives `(path, low, node[16])` from `MerklePathAir` (the index bits
/// of the path's levels and the node it reaches), looks `(round, query, low + 2^level high)` up
/// on the index bus (the sampled query index) and takes `(tree, level, high, node)` from the
/// authentication bus. `high` is the node's index in its level; it is bound by that statement.
pub struct BindAir {
    root_bus: BusIndex,
    index_bus: BusIndex,
    auth_bus: BusIndex,
    prep: RowMajorMatrix<BabyBear>,
}

impl BindAir {
    /// Path `i` of `MerklePathAir` is `paths[i]`.
    pub fn new(root_bus: BusIndex, index_bus: BusIndex, auth_bus: BusIndex, paths: &[PathBinding]) -> Self {
        Self::new_at(root_bus, index_bus, auth_bus, paths, HashBase::default())
    }

    /// As [`Self::new`] for a circuit whose paths start at `base.path` on the root bus and whose
    /// trees start at `base.tree` on the authentication bus.
    pub fn new_at(root_bus: BusIndex, index_bus: BusIndex, auth_bus: BusIndex, paths: &[PathBinding], base: HashBase) -> Self {
        let rows = paths.len().next_power_of_two();
        let mut prep = vec![BabyBear::ZERO; rows * 7];
        for (i, b) in paths.iter().enumerate() {
            assert!(b.level <= 27);
            let p = &mut prep[i * 7..(i + 1) * 7];
            p[0] = BabyBear::ONE;
            p[1] = BabyBear::from_usize(base.path + i);
            p[2] = BabyBear::from_usize(b.round);
            p[3] = BabyBear::from_usize(b.query);
            p[4] = BabyBear::from_usize(base.tree + b.tree);
            p[5] = BabyBear::from_usize(b.level);
            p[6] = BabyBear::from_usize(1 << b.level);
        }
        Self { root_bus, index_bus, auth_bus, prep: RowMajorMatrix::new(prep, 7) }
    }
}

impl BaseAirWithPublicValues<BabyBear> for BindAir {}
impl PartitionedBaseAir<BabyBear> for BindAir {}
impl BaseAir<BabyBear> for BindAir {
    fn width(&self) -> usize {
        B_NODE + DIGEST
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for BindAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let pl = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let lr = main.row_slice(0).unwrap();
        let local: &[AB::Var] = &lr;
        let active = p[0].clone();
        let node: Vec<AB::Expr> = (0..DIGEST).map(|i| local[B_NODE + i].into()).collect();
        let mut path = vec![p[1].clone(), local[B_LOW].into()];
        path.extend(node.iter().cloned());
        builder.push_interaction(self.root_bus, path, -active.clone(), 1);
        let index = p[6].clone() * local[B_HIGH] + local[B_LOW];
        builder.push_interaction(self.index_bus, [p[2].clone(), p[3].clone(), index], active.clone(), 1);
        let mut key = vec![p[4].clone(), p[5].clone(), local[B_HIGH].into()];
        key.extend(node);
        builder.push_interaction(self.auth_bus, key, active, 1);
    }
}

/// Main trace of [`BindAir`]: `(low, high, node)` per path.
pub fn bind_trace(paths: &[(u32, u32, Digest)]) -> RowMajorMatrix<BabyBear> {
    let rows = paths.len().next_power_of_two();
    let w = B_NODE + DIGEST;
    let mut values = vec![BabyBear::ZERO; rows * w];
    for (r, (low, high, node)) in paths.iter().enumerate() {
        values[r * w + B_LOW] = BabyBear::from_u32(*low);
        values[r * w + B_HIGH] = BabyBear::from_u32(*high);
        values[r * w + B_NODE..(r + 1) * w].copy_from_slice(node);
    }
    RowMajorMatrix::new(values, w)
}

/// The binding of the union walk, one row per opened coset: receives `(id, digest)` of the query
/// digest from the digest bus, looks `(round, query, index)` up on the index bus and takes
/// `(tree, 0, index, digest)` from the authentication bus. There is no path AIR: [`TopAir`] holds
/// every level of every tree, each node of the union of the paths once.
pub struct LeafBindAir {
    digest_bus: BusIndex,
    index_bus: BusIndex,
    auth_bus: BusIndex,
    prep: RowMajorMatrix<BabyBear>,
}

const LB_PREP: usize = 5;

impl LeafBindAir {
    /// `ids[i]`: the digest id of the query digest of `paths[i]`, whose level must be 0.
    pub fn new_at(digest_bus: BusIndex, index_bus: BusIndex, auth_bus: BusIndex, paths: &[PathBinding], ids: &[usize], base: HashBase) -> Self {
        assert_eq!(paths.len(), ids.len());
        let rows = paths.len().next_power_of_two();
        let mut prep = vec![BabyBear::ZERO; rows * LB_PREP];
        for (i, (b, &id)) in paths.iter().zip(ids).enumerate() {
            assert_eq!(b.level, 0, "the union walk binds the query digest itself");
            let p = &mut prep[i * LB_PREP..(i + 1) * LB_PREP];
            p[0] = BabyBear::ONE;
            p[1] = BabyBear::from_usize(id);
            p[2] = BabyBear::from_usize(b.round);
            p[3] = BabyBear::from_usize(b.query);
            p[4] = BabyBear::from_usize(base.tree + b.tree);
        }
        Self { digest_bus, index_bus, auth_bus, prep: RowMajorMatrix::new(prep, LB_PREP) }
    }
}

impl BaseAirWithPublicValues<BabyBear> for LeafBindAir {}
impl PartitionedBaseAir<BabyBear> for LeafBindAir {}
impl BaseAir<BabyBear> for LeafBindAir {
    fn width(&self) -> usize {
        1 + DIGEST
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for LeafBindAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let pl = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let lr = main.row_slice(0).unwrap();
        let local: &[AB::Var] = &lr;
        let active = p[0].clone();
        let index: AB::Expr = local[0].into();
        let digest: Vec<AB::Expr> = (0..DIGEST).map(|i| local[1 + i].into()).collect();
        let mut leaf = vec![p[1].clone()];
        leaf.extend(digest.iter().cloned());
        builder.push_interaction(self.digest_bus, leaf, -active.clone(), 1);
        builder.push_interaction(self.index_bus, [p[2].clone(), p[3].clone(), index.clone()], active.clone(), 1);
        let mut key = vec![p[4].clone(), AB::Expr::ZERO, index];
        key.extend(digest);
        builder.push_interaction(self.auth_bus, key, active, 1);
    }
}

/// Main trace of [`LeafBindAir`]: `(index, digest)` per opened coset, from the plan's `bound`.
pub fn leaf_bind_trace(bound: &[(u32, u32, Digest)]) -> RowMajorMatrix<BabyBear> {
    let rows = bound.len().next_power_of_two();
    let w = 1 + DIGEST;
    let mut values = vec![BabyBear::ZERO; rows * w];
    for (r, (low, index, digest)) in bound.iter().enumerate() {
        assert_eq!(*low, 0);
        values[r * w] = BabyBear::from_u32(*index);
        values[r * w + 1..(r + 1) * w].copy_from_slice(digest);
    }
    RowMajorMatrix::new(values, w)
}

// ---------------------------------------------------------------------------------------------
// The plan for a set of opened cosets.
// ---------------------------------------------------------------------------------------------

/// One opened coset of one tree: the `2^k` leaf inputs, the query index and the Merkle path of
/// the query digest. The query digest is the root of the `2^k` leaf hashes, or with
/// coset leaves ([`MerkleLeaf::Coset`]) one hash of the whole coset (rows in opening order, then
/// the salt).
#[derive(Clone, Debug)]
pub struct CosetOpening {
    pub round: usize,
    pub query: usize,
    /// The tree within the round (the commitment number in round 0, 0 later).
    pub tree: usize,
    /// Index into [`CommitAir`]'s trees.
    pub commit: usize,
    pub leaves: Vec<Vec<BabyBear>>,
    /// The salt of the query (`hiding-merkle`), as base-field coefficients; empty without it.
    pub salt: Vec<BabyBear>,
    pub index: u32,
    pub siblings: Vec<Digest>,
}

/// Offsets that keep several verifier circuits apart on shared hashing buses: one set of leaf,
/// path and tree-top AIRs can then hash for all children of a node. The first circuit has the
/// default (all zero); the next one starts where the previous one's ids end.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HashBase {
    /// Added to the digest ids (digest bus).
    pub digest: usize,
    /// Added to the path numbers (root bus).
    pub path: usize,
    /// Added to the tree numbers (cell bus and authentication bus).
    pub tree: usize,
    /// Added to the round numbers on the value bus.
    pub round: usize,
}

/// Shapes and witness data of the hashing AIRs for a list of opened cosets.
#[derive(Clone, Debug, Default)]
pub struct HashPlan {
    pub leaf_shapes: Vec<LeafShape>,
    pub leaf_inputs: Vec<Vec<BabyBear>>,
    /// `(left id, right id, out id)` and the two child digests per node of the cosets' own
    /// trees; empty with coset leaves.
    pub nodes: Vec<(usize, usize, usize)>,
    pub node_inputs: Vec<(Digest, Digest)>,
    /// The lower levels of every path (below the levels of [`TopAir`]); none in the union walk.
    pub paths: Vec<MerklePath>,
    /// The digest id of every coset's query digest.
    pub path_leaf_ids: Vec<usize>,
    pub bindings: Vec<PathBinding>,
    /// `(low, high, node)` per path: the main trace of [`BindAir`].
    pub bound: Vec<(u32, u32, Digest)>,
    /// The root every path leads to.
    pub roots: Vec<Digest>,
    /// Per tree: the levels between the query digest and the root.
    pub depths: Vec<usize>,
    /// Per tree: how often its root's statement is taken.
    pub commit_lookups: Vec<usize>,
    /// `(tree, level)` per node of [`TopAir`], and its witness.
    pub top_shape: Vec<(usize, usize)>,
    pub top_nodes: Vec<TopNode>,
    /// The offsets the ids of this plan carry.
    pub base: HashBase,
    /// The union walk: [`TopAir`] holds every level, the cosets are bound by [`LeafBindAir`].
    pub union: bool,
}

/// Levels of a tree of `depth` levels that [`TopAir`] hashes for `queries` paths: as many as
/// hold fewer nodes than there are paths, leaving at least one level to the paths.
pub fn top_levels(depth: usize, queries: usize) -> usize {
    if queries < 2 || depth < 2 {
        return 0;
    }
    (queries.ilog2() as usize).min(depth - 1)
}

impl HashPlan {
    /// The plan of `cosets` of a proof whose WHIR commitments have Merkle leaves `leaf` (from
    /// its verifying key).
    pub fn new(cosets: &[CosetOpening], leaf: MerkleLeaf) -> Self {
        Self::new_at(cosets, leaf, HashBase::default())
    }

    /// The base of the circuit after this one on shared hashing buses. `rounds`: the WHIR rounds
    /// of the proof.
    pub fn next_base(&self, rounds: usize) -> HashBase {
        HashBase {
            digest: self.leaf_shapes.iter().map(|s| s.digest_id + 1).chain(self.nodes.iter().map(|n| n.2 + 1)).max().unwrap_or(self.base.digest),
            path: self.base.path + self.paths.len(),
            tree: self.base.tree + self.depths.len(),
            round: self.base.round + rounds,
        }
    }

    /// As [`Self::new`], with the ids on the shared buses starting at `base`. Path bindings and
    /// commitment lists keep the trees of this proof numbered from zero; [`BindAir::new_at`] and
    /// [`CommitAir::new_at`] add the base.
    pub fn new_at(cosets: &[CosetOpening], leaf: MerkleLeaf, base: HashBase) -> Self {
        Self::build(cosets, leaf, base, false)
    }

    /// The union walk of `cosets`: every node a query path visits is hashed once in [`TopAir`],
    /// from the root down to the query digests. The level `j` levels below the root has room for
    /// `min(2^j, queries)` nodes, which depends on the shape only.
    pub fn union_at(cosets: &[CosetOpening], leaf: MerkleLeaf, base: HashBase) -> Self {
        Self::build(cosets, leaf, base, true)
    }

    fn build(cosets: &[CosetOpening], leaf: MerkleLeaf, base: HashBase, union: bool) -> Self {
        use std::collections::HashMap;
        let hasher = p24_merkle_hasher();
        let mut plan = Self { base, union, ..Self::default() };
        let trees = cosets.iter().map(|c| c.commit + 1).max().unwrap_or(0);
        let mut queries = vec![0usize; trees];
        plan.depths = vec![0; trees];
        for c in cosets {
            queries[c.commit] += 1;
            assert!(plan.depths[c.commit] == 0 || plan.depths[c.commit] == c.siblings.len(), "paths of one tree have one depth");
            plan.depths[c.commit] = c.siblings.len();
        }
        // The level the paths of a tree reach.
        let reach: Vec<usize> = (0..trees).map(|t| if union { 0 } else { plan.depths[t] - top_levels(plan.depths[t], queries[t]) }).collect();
        // The nodes of the upper levels the proof contains, `(tree, level, index)`: on a path or
        // a sibling of one. A node on a path is written last, so that a path that does not
        // lead to the commitment cannot borrow another path's node.
        let mut known: HashMap<(usize, usize, u32), Digest> = HashMap::new();
        let mut on_path: Vec<(usize, usize, u32, Digest)> = Vec::new();
        for (g, c) in cosets.iter().enumerate() {
            let n = c.leaves.len();
            assert!(n.is_power_of_two() && n >= 2);
            let id = |node: usize| base.digest + g * 2 * n + node;
            let mut heap = vec![[BabyBear::ZERO; DIGEST]; 2 * n];
            let kind = |j: usize| {
                if c.round == 0 {
                    LeafKind::Cells { query: c.query, j, tree: base.tree + c.tree }
                } else {
                    LeafKind::Value { round: base.round + c.round, query: c.query, j }
                }
            };
            if leaf == MerkleLeaf::Coset {
                // The engine's `coset_leaf_input`: the rows in opening order, then the salt.
                let len = c.leaves.iter().map(Vec::len).sum();
                let input: Vec<BabyBear> = c.leaves.iter().flatten().chain(&c.salt).copied().collect();
                plan.leaf_shapes.push(LeafShape { kind: kind(0), len, salt: c.salt.len(), digest_id: id(1) });
                heap[1] = hasher.hash_slice(&input);
                plan.leaf_inputs.push(input);
            } else {
                for (j, leaf) in c.leaves.iter().enumerate() {
                    let input: Vec<BabyBear> = leaf.iter().chain(&c.salt).copied().collect();
                    plan.leaf_shapes.push(LeafShape { kind: kind(j), len: leaf.len(), salt: c.salt.len(), digest_id: id(n + j) });
                    heap[n + j] = hasher.hash_slice(&input);
                    plan.leaf_inputs.push(input);
                }
                for node in (1..n).rev() {
                    plan.nodes.push((id(2 * node), id(2 * node + 1), id(node)));
                    plan.node_inputs.push((heap[2 * node], heap[2 * node + 1]));
                    heap[node] = hasher.compress(heap[2 * node], heap[2 * node + 1]);
                }
            }
            let level = reach[c.commit];
            let mut cur = heap[1];
            let mut end = cur;
            for (l, sibling) in c.siblings.iter().enumerate() {
                let idx = c.index >> l;
                if l == level {
                    end = cur;
                }
                if l >= level {
                    on_path.push((c.commit, l, idx, cur));
                    known.entry((c.commit, l, idx ^ 1)).or_insert(*sibling);
                }
                cur = if idx & 1 == 0 { hasher.compress(cur, *sibling) } else { hasher.compress(*sibling, cur) };
            }
            if level == c.siblings.len() {
                end = cur;
            }
            let low = c.index & ((1u32 << level) - 1);
            if !union {
                plan.paths.push(MerklePath { leaf: heap[1], index: low, siblings: c.siblings[..level].to_vec() });
            }
            plan.path_leaf_ids.push(id(1));
            plan.bindings.push(PathBinding { round: c.round, query: c.query, tree: c.commit, level });
            plan.bound.push((low, c.index >> level, end));
            plan.roots.push(cur);
        }
        for (tree, l, idx, digest) in on_path {
            known.insert((tree, l, idx), digest);
        }
        // The nodes of the upper levels, from the root down: per level the distinct nodes on the
        // paths, then repeats of the first one up to the level's room.
        let mut uses: HashMap<(usize, usize, u32), u32> = HashMap::new();
        for (b, &(_, high, _)) in plan.bindings.iter().zip(&plan.bound) {
            *uses.entry((b.tree, b.level, high)).or_insert(0) += 1;
        }
        let mut placed: Vec<(usize, usize, u32, bool)> = Vec::new();
        for tree in 0..trees {
            let depth = plan.depths[tree];
            for level in (reach[tree] + 1..=depth).rev() {
                let mut distinct: Vec<u32> = cosets.iter().filter(|c| c.commit == tree).map(|c| c.index >> level).collect();
                distinct.sort_unstable();
                distinct.dedup();
                let room = (1usize << (depth - level)).min(queries[tree]);
                assert!(distinct.len() <= room);
                for k in 0..room {
                    let idx = distinct[if k < distinct.len() { k } else { 0 }];
                    placed.push((tree, level, idx, k < distinct.len()));
                    *uses.entry((tree, level, idx)).or_insert(0) += 1;
                }
            }
        }
        for &(tree, level, idx, first) in &placed {
            let child = |i: u32| known.get(&(tree, level - 1, i)).copied().unwrap_or([BabyBear::ZERO; DIGEST]);
            let used = |i: u32| if first { uses.get(&(tree, level - 1, i)).copied().unwrap_or(0) } else { 0 };
            plan.top_shape.push((base.tree + tree, level));
            plan.top_nodes.push(TopNode { left: child(2 * idx), right: child(2 * idx + 1), idx, left_uses: used(2 * idx), right_uses: used(2 * idx + 1) });
        }
        plan.commit_lookups = (0..trees).map(|t| if reach[t] == plan.depths[t] { queries[t] } else { 1 }).collect();
        plan
    }

    /// Depths of the paths of `MerklePathAir`.
    pub fn path_depths(&self) -> Vec<usize> {
        self.paths.iter().map(|p| p.siblings.len()).collect()
    }
}
