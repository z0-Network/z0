//! Merkle path AIR (M5 step 1, plan 13.14): the in-circuit counterpart of the native
//! `verifier::whir::merkle_verify` over the inner configuration's Poseidon2-BabyBear-24 node
//! compression (`P24SpongeCompress`: the sponge with domain tag 1 over `left || right`, four
//! permutations).
//!
//! One row per permutation, four rows per tree level. With `bit` the path's index bit of the
//! level, the level hashes `cur || sibling` (`bit = 0`) or `sibling || cur` (`bit = 1`); the
//! digest is the next level's `cur`. The four absorbed blocks are `left[0..8]`, `left[8..16]`,
//! `right[0..8]`, `right[8..16]`; the two blocks on the path's side are constrained to `cur`, the
//! other two are the sibling (free witness).
//!
//! The number of paths and their depths are fixed by the verifier circuit and preprocessed.
//!
//! Buses, once per path:
//! * `leaf_bus`: receives `(leaf id, leaf digest[16])` on the first row of a path, from the AIR
//!   that produced the digest (the leaf id is the path number unless given).
//! * `root_bus`: sends `(path, index, root[16])` on the last row. The receiver is the query logic, which
//!   compares `index` with the sampled query index and `root` with the commitment.
//!
//! Main: Poseidon2 columns, `block[8]`, `cur[16]`, `bit`, `acc` (the index bits accumulated so
//! far). Preprocessed: `pos[4]` (row within the level), `start`, `link` (first row of a level
//! other than the first), `end`, `pow` (`2^level`), `path`.

use std::borrow::Borrow;

use openvm_stark_backend::{
    air_builders::sub::SubAirBuilder,
    interaction::{BusIndex, InteractionBuilder},
    p3_air::{Air, BaseAir, BaseAirWithPublicValues, PairBuilder},
    p3_field::PrimeCharacteristicRing,
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    p3_symmetric::Permutation,
    PartitionedBaseAir,
};
use p3_baby_bear::{default_babybear_poseidon2_24, BabyBear, GenericPoseidon2LinearLayersBabyBear};
use p3_poseidon2_air::{generate_trace_rows, Poseidon2Air};

use crate::poseidon2_24::{constants, output, P24Cols, P24Sub, BLOCK, DIGEST, P24_COLS, RATE, SBOX_REGISTERS, WIDTH};

/// Domain tag of the node compression (`P24Sponge::NODE_TAG`).
pub const NODE_TAG: u32 = 1;
/// Permutations per tree level.
pub const ROWS_PER_LEVEL: usize = 2 * DIGEST / RATE;

/// First column of `cur[16]`.
pub const CUR: usize = BLOCK + RATE;
pub const BIT: usize = CUR + DIGEST;
pub const ACC: usize = BIT + 1;
/// Main width of the Merkle path AIR.
pub const MERKLE_WIDTH: usize = ACC + 1;

const P_POS: usize = 0;
const P_START: usize = ROWS_PER_LEVEL;
const P_LINK: usize = P_START + 1;
const P_END: usize = P_START + 2;
const P_POW: usize = P_START + 3;
const P_PATH: usize = P_START + 4;
const P_LEAF_ID: usize = P_START + 5;
/// Preprocessed width of the Merkle path AIR.
pub const MERKLE_PREP_WIDTH: usize = P_LEAF_ID + 1;

pub type Digest = [BabyBear; DIGEST];

/// One authentication path: the leaf digest, the leaf index and the siblings, leaf level first.
#[derive(Clone, Debug)]
pub struct MerklePath {
    pub leaf: Digest,
    pub index: u32,
    pub siblings: Vec<Digest>,
}

/// Rows the paths with the given depths need.
pub fn merkle_rows(depths: &[usize]) -> usize {
    depths.iter().sum::<usize>() * ROWS_PER_LEVEL
}

/// The Merkle path AIR for a fixed list of path depths. Path `i` of the list has id `i`.
pub struct MerklePathAir {
    perm: P24Sub,
    leaf_bus: BusIndex,
    root_bus: BusIndex,
    prep: RowMajorMatrix<BabyBear>,
}

impl MerklePathAir {
    pub fn new(leaf_bus: BusIndex, root_bus: BusIndex, depths: &[usize], log_rows: usize) -> Self {
        let ids: Vec<usize> = (0..depths.len()).collect();
        Self::with_leaf_ids(leaf_bus, root_bus, depths, &ids, log_rows)
    }

    /// As [`Self::new`], with the id under which each path's leaf digest is received.
    pub fn with_leaf_ids(leaf_bus: BusIndex, root_bus: BusIndex, depths: &[usize], leaf_ids: &[usize], log_rows: usize) -> Self {
        Self::part(leaf_bus, root_bus, depths, leaf_ids, 0, log_rows)
    }

    /// A part of the paths in its own AIR: the paths `first_path ..` of the circuit's list (two
    /// AIRs of different heights hold a list that would leave a single table half empty).
    pub fn part(leaf_bus: BusIndex, root_bus: BusIndex, depths: &[usize], leaf_ids: &[usize], first_path: usize, log_rows: usize) -> Self {
        assert_eq!(depths.len(), leaf_ids.len());
        let rows = 1usize << log_rows;
        assert!(merkle_rows(depths) <= rows, "Merkle path AIR: more permutations than rows");
        let mut prep = vec![BabyBear::ZERO; rows * MERKLE_PREP_WIDTH];
        let mut row = 0;
        for (path, &depth) in depths.iter().enumerate() {
            assert!(depth > 0 && depth <= 27, "Merkle path depth out of range (the index must fit the field)");
            for level in 0..depth {
                for pos in 0..ROWS_PER_LEVEL {
                    let p = &mut prep[row * MERKLE_PREP_WIDTH..(row + 1) * MERKLE_PREP_WIDTH];
                    p[P_POS + pos] = BabyBear::ONE;
                    p[P_START] = BabyBear::from_bool(level == 0 && pos == 0);
                    p[P_LINK] = BabyBear::from_bool(level > 0 && pos == 0);
                    p[P_END] = BabyBear::from_bool(level == depth - 1 && pos == ROWS_PER_LEVEL - 1);
                    p[P_POW] = BabyBear::from_u32(1 << level);
                    p[P_PATH] = BabyBear::from_usize(first_path + path);
                    p[P_LEAF_ID] = BabyBear::from_usize(leaf_ids[path]);
                    row += 1;
                }
            }
        }
        Self {
            perm: P24Sub(Poseidon2Air::new(constants())),
            leaf_bus,
            root_bus,
            prep: RowMajorMatrix::new(prep, MERKLE_PREP_WIDTH),
        }
    }
}

impl BaseAirWithPublicValues<BabyBear> for MerklePathAir {}
impl PartitionedBaseAir<BabyBear> for MerklePathAir {}
impl BaseAir<BabyBear> for MerklePathAir {
    fn width(&self) -> usize {
        MERKLE_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for MerklePathAir {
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
        let bit: AB::Expr = local[BIT].into();
        let not_bit = AB::Expr::ONE - bit.clone();
        let real: AB::Expr = (0..ROWS_PER_LEVEL).map(|k| p[P_POS + k].clone()).sum();
        // The next row continues this row's hash (rows 1..3 of a level).
        let next_cont: AB::Expr = (1..ROWS_PER_LEVEL).map(|k| pn[P_POS + k].clone()).sum();

        // Row 0 of a level starts the node hash: block, zeros, the node tag.
        for i in 0..WIDTH {
            let expected: AB::Expr = if i < RATE {
                local[BLOCK + i].into()
            } else if i == WIDTH - 1 {
                AB::Expr::from_u32(NODE_TAG)
            } else {
                AB::Expr::ZERO
            };
            builder.assert_zero(p[P_POS].clone() * (lc.inputs[i].into() - expected));
        }
        // Rows 1..3 absorb a full block over the previous output. No transition selector is needed
        // for the constraints gated by the next row's `pos[1..]` or `link` flags: the first row of
        // the trace is never such a row, so the wrap-around pair is excluded (and the degree stays
        // at 3).
        for i in 0..WIDTH {
            let expected: AB::Expr = if i < RATE { next[BLOCK + i].into() } else { output(lc, i).into() };
            builder.assert_zero(next_cont.clone() * (nc.inputs[i].into() - expected));
        }
        // The path's side of the level is `cur`: left (rows 0, 1) if bit = 0, right (rows 2, 3)
        // if bit = 1.
        builder.assert_zero(real.clone() * bit.clone() * not_bit.clone());
        for half in 0..2 {
            for i in 0..RATE {
                let cur: AB::Expr = local[CUR + half * RATE + i].into();
                let diff = local[BLOCK + i].into() - cur;
                builder.assert_zero(p[P_POS + half].clone() * not_bit.clone() * diff.clone());
                builder.assert_zero(p[P_POS + 2 + half].clone() * bit.clone() * diff);
            }
        }
        // Within a level `cur`, `bit` and `acc` are constant.
        for c in (CUR..CUR + DIGEST).chain([BIT, ACC]) {
            builder.assert_zero(next_cont.clone() * (next[c].into() - local[c].into()));
        }
        // The next level continues from this level's digest and adds its index bit.
        for i in 0..DIGEST {
            builder.assert_zero(pn[P_LINK].clone() * (next[CUR + i].into() - output(lc, i).into()));
        }
        builder.assert_zero(
            pn[P_LINK].clone() * (next[ACC].into() - local[ACC].into() - pn[P_POW].clone() * next[BIT].into()),
        );
        builder.assert_zero(p[P_START].clone() * (local[ACC].into() - bit));

        let mut leaf: Vec<AB::Expr> = vec![p[P_LEAF_ID].clone()];
        leaf.extend((0..DIGEST).map(|i| local[CUR + i].into()));
        builder.push_interaction(self.leaf_bus, leaf, -p[P_START].clone(), 1);
        let mut root: Vec<AB::Expr> = vec![p[P_PATH].clone(), local[ACC].into()];
        root.extend((0..DIGEST).map(|i| output(lc, i).into()));
        builder.push_interaction(self.root_bus, root, p[P_END].clone(), 1);
    }
}

/// Main trace of the Merkle path AIR, and the root each path leads to.
pub fn merkle_trace(paths: &[MerklePath], log_rows: usize) -> (RowMajorMatrix<BabyBear>, Vec<Digest>) {
    let rows = 1usize << log_rows;
    let perm = default_babybear_poseidon2_24();
    let mut inputs: Vec<[BabyBear; WIDTH]> = Vec::with_capacity(rows);
    // block, cur, bit, acc per row.
    let mut extra: Vec<[BabyBear; MERKLE_WIDTH - P24_COLS]> = Vec::with_capacity(rows);
    let mut roots = Vec::with_capacity(paths.len());
    for path in paths {
        let mut cur = path.leaf;
        let mut acc = 0u32;
        for (level, sibling) in path.siblings.iter().enumerate() {
            let bit = (path.index >> level) & 1;
            acc |= bit << level;
            let (left, right) = if bit == 0 { (&cur, sibling) } else { (sibling, &cur) };
            let mut state = [BabyBear::ZERO; WIDTH];
            state[WIDTH - 1] = BabyBear::from_u32(NODE_TAG);
            for block in [&left[..RATE], &left[RATE..], &right[..RATE], &right[RATE..]] {
                state[..RATE].copy_from_slice(block);
                inputs.push(state);
                let mut e = [BabyBear::ZERO; MERKLE_WIDTH - P24_COLS];
                e[..RATE].copy_from_slice(block);
                e[CUR - P24_COLS..CUR - P24_COLS + DIGEST].copy_from_slice(&cur);
                e[BIT - P24_COLS] = BabyBear::from_u32(bit);
                e[ACC - P24_COLS] = BabyBear::from_u32(acc);
                extra.push(e);
                perm.permute_mut(&mut state);
            }
            cur = core::array::from_fn(|i| state[i]);
        }
        roots.push(cur);
    }
    assert!(inputs.len() <= rows, "Merkle trace: more permutations than rows");
    inputs.resize(rows, [BabyBear::ZERO; WIDTH]);
    extra.resize(rows, [BabyBear::ZERO; MERKLE_WIDTH - P24_COLS]);
    let p24 = generate_trace_rows::<BabyBear, GenericPoseidon2LinearLayersBabyBear, WIDTH, 7, SBOX_REGISTERS, 4, 21>(
        inputs,
        &constants(),
        0,
    );
    let mut values = Vec::with_capacity(rows * MERKLE_WIDTH);
    for (r, e) in extra.iter().enumerate() {
        values.extend_from_slice(&p24.row_slice(r).unwrap());
        values.extend_from_slice(e);
    }
    (RowMajorMatrix::new(values, MERKLE_WIDTH), roots)
}
