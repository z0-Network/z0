//! The public values of a verifier circuit as one digest.
//!
//! A circuit that verifies proofs exposes, instead of the proofs' public values, the
//! Poseidon2-24 sponge digest (overwrite mode, zero IV, the domain in the last capacity
//! element) of those public values in order: child 0's first, then child 1's, and so on. The
//! values are read at their transcript positions, where the inner verifier observes them, so the
//! digest binds exactly what the proofs were verified against.
//!
//! A block's tree has one shape: a leaf circuit per payment ([`LEAF_TAG`] over the payment
//! proof's public values), levels of nodes over `fan_in` children ([`NODE_TAG`] over their
//! digests, a short level padded with its last entry), and the root ([`ROOT_TAG`] over the count
//! and the top digest), whose public values are that digest and the count. The native verifier
//! recomputes them from the statements with [`root_statement`].
//!
//! The domain of a digest is its tag and the number of absorbed values ([`domain`]), so a
//! digest fixes the length of its input: an overwrite sponge alone would give `v` and `v`
//! followed by the rate elements its last block leaves unwritten one digest.

use std::borrow::Borrow;

use openvm_stark_backend::{
    air_builders::sub::SubAirBuilder,
    interaction::{BusIndex, InteractionBuilder},
    p3_air::{Air, AirBuilderWithPublicValues, BaseAir, BaseAirWithPublicValues, PairBuilder},
    p3_field::PrimeCharacteristicRing,
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    p3_symmetric::Permutation,
    PartitionedBaseAir,
};
use p3_baby_bear::{default_babybear_poseidon2_24, BabyBear};
use p3_poseidon2_air::Poseidon2Air;

use crate::poseidon2_24::{constants, output, sponge_rows, sponge_trace, P24Cols, P24Sub, SpongeHash, BLOCK, DIGEST, P24_COLS, RATE, SPONGE_WIDTH, WIDTH};

/// Domain tags (Merkle leaves use 0, nodes 1): the digest of a payment proof's public values,
/// of a node's children's digests, and the root's digest of the count and the top digest.
pub const LEAF_TAG: u32 = 2;
pub const NODE_TAG: u32 = 3;
pub const ROOT_TAG: u32 = 4;

const P_FIRST: usize = 0;
const P_CONT: usize = 1;
const P_TAG: usize = 2;
const P_LAST: usize = 3;
const P_MASK: usize = 4;
/// Per rate position: the child and the transcript position of the absorbed value.
const P_CHILD: usize = P_MASK + RATE;
const P_POS: usize = P_CHILD + RATE;
/// On the first row of a root: the first absorbed value is the count, a public value.
const P_COUNT: usize = P_POS + RATE;
const PREP_WIDTH: usize = P_COUNT + 1;

/// Most values one digest absorbs (and the largest count of a root).
pub const MAX_VALUES: usize = 1 << 27;

/// The capacity element of a digest under `tag` of `len` values: `tag + 8 len`. It is below the
/// field order and never 0 or 1, the Merkle tags.
pub fn domain(tag: u32, len: usize) -> u32 {
    assert!((LEAF_TAG..8).contains(&tag) && len > 0 && len <= MAX_VALUES, "digest domain");
    tag + 8 * len as u32
}

/// The digest of `values` under `tag`, natively.
pub fn tagged_digest(tag: u32, values: &[BabyBear]) -> [BabyBear; DIGEST] {
    assert!(!values.is_empty(), "a digest of no public values");
    let perm = default_babybear_poseidon2_24();
    let mut state = [BabyBear::ZERO; WIDTH];
    state[WIDTH - 1] = BabyBear::from_u32(domain(tag, values.len()));
    for chunk in values.chunks(RATE) {
        state[..chunk.len()].copy_from_slice(chunk);
        perm.permute_mut(&mut state);
    }
    core::array::from_fn(|i| state[i])
}

/// The public values of a leaf circuit over a payment proof with public values `values`.
pub fn leaf_digest(values: &[BabyBear]) -> [BabyBear; DIGEST] {
    tagged_digest(LEAF_TAG, values)
}

/// The public values of a node over children with public values `values`, concatenated.
pub fn node_digest(values: &[BabyBear]) -> [BabyBear; DIGEST] {
    tagged_digest(NODE_TAG, values)
}

/// The levels of nodes over `n` leaves at `fan_in`: ceil(log_fan_in(n)), 0 for one leaf.
pub fn tree_depth(n: usize, fan_in: usize) -> usize {
    assert!(n > 0 && fan_in > 1);
    let (mut depth, mut width) = (0, n);
    while width > 1 {
        width = width.div_ceil(fan_in);
        depth += 1;
    }
    depth
}

/// One level of nodes with `fan_in` children each, natively: the node digest of every `fan_in`
/// consecutive entries in order. A level whose length `fan_in` does not divide is padded with
/// its last entry, so the last node verifies that proof again: no proof from outside the block
/// enters the tree.
pub fn level_digests<V: AsRef<[BabyBear]>>(level: &[V], fan_in: usize) -> Vec<Vec<BabyBear>> {
    assert!(!level.is_empty() && fan_in > 1);
    level
        .chunks(fan_in)
        .map(|group| {
            let last = group[group.len() - 1].as_ref();
            let pad = (group.len()..fan_in).flat_map(|_| last.iter().copied());
            let values: Vec<BabyBear> = group.iter().flat_map(|v| v.as_ref().iter().copied()).chain(pad).collect();
            node_digest(&values).to_vec()
        })
        .collect()
}

/// The digest of the tree over `leaves` (the public values of the payment proofs, in block
/// order): a leaf circuit per payment, then levels of `fan_in` until one digest is left.
pub fn top_digest<V: AsRef<[BabyBear]>>(leaves: &[V], fan_in: usize) -> Vec<BabyBear> {
    let mut level: Vec<Vec<BabyBear>> = leaves.iter().map(|v| leaf_digest(v.as_ref()).to_vec()).collect();
    assert!(!level.is_empty());
    while level.len() > 1 {
        level = level_digests(&level, fan_in);
    }
    level.pop().unwrap()
}

/// The root's public values for a child with public values `top` and a block of `count`
/// payments: `H_root(count || top)` and the count.
pub fn root_values(count: usize, top: &[BabyBear]) -> Vec<BabyBear> {
    assert!(count > 0 && count <= MAX_VALUES, "root count");
    let n = BabyBear::from_usize(count);
    let mut out = tagged_digest(ROOT_TAG, &[&[n][..], top].concat()).to_vec();
    out.push(n);
    out
}

/// The public values of the root over `leaves` at `fan_in`: what the native verifier compares the
/// root proof against. Lists that differ in length, order or any value give different values.
pub fn root_statement<V: AsRef<[BabyBear]>>(leaves: &[V], fan_in: usize) -> Vec<BabyBear> {
    root_values(leaves.len(), &top_digest(leaves, fan_in))
}

fn log_rows(tag: u32, len: usize) -> usize {
    sponge_rows(&[(domain(tag, len), len)]).next_power_of_two().max(2).trailing_zeros() as usize
}

/// The digest under `tag` of the values at transcript positions `positions` of each of
/// `children` circuits (looked up as `(c, position, value)` for several children, as
/// `(position, value)` for one), equal to the first [`DIGEST`] public values. With `count` the
/// first absorbed value is the next public value instead (the root's count).
pub struct DigestAir {
    perm: P24Sub,
    bus: BusIndex,
    tagged: bool,
    count: bool,
    prep: RowMajorMatrix<BabyBear>,
}

impl DigestAir {
    pub fn new(bus: BusIndex, positions: &[usize], children: usize, tag: u32, count: bool) -> Self {
        let items: Vec<(usize, usize)> =
            count.then_some((0, 0)).into_iter().chain((0..children).flat_map(|c| positions.iter().map(move |&t| (c, t)))).collect();
        let rows = 1usize << log_rows(tag, items.len());
        let mut prep = vec![BabyBear::ZERO; rows * PREP_WIDTH];
        assert!(!items.is_empty(), "a digest of no public values");
        let blocks = items.len().div_ceil(RATE);
        for r in 0..rows {
            let p = &mut prep[r * PREP_WIDTH..(r + 1) * PREP_WIDTH];
            p[P_FIRST] = BabyBear::from_bool(r == 0 || r >= blocks);
            p[P_CONT] = BabyBear::from_bool(r > 0 && r < blocks);
            if r == 0 {
                p[P_TAG] = BabyBear::from_u32(domain(tag, items.len()));
                p[P_COUNT] = BabyBear::from_bool(count);
            }
            p[P_LAST] = BabyBear::from_bool(r + 1 == blocks);
            if r < blocks {
                for (i, &(c, t)) in items.iter().skip(r * RATE).take(RATE).enumerate() {
                    p[P_MASK + i] = BabyBear::ONE;
                    p[P_CHILD + i] = BabyBear::from_usize(c);
                    p[P_POS + i] = BabyBear::from_usize(t);
                }
            }
        }
        Self { perm: P24Sub(Poseidon2Air::new(constants())), bus, tagged: children > 1, count, prep: RowMajorMatrix::new(prep, PREP_WIDTH) }
    }
}

impl BaseAirWithPublicValues<BabyBear> for DigestAir {
    fn num_public_values(&self) -> usize {
        DIGEST + usize::from(self.count)
    }
}
impl PartitionedBaseAir<BabyBear> for DigestAir {}
impl BaseAir<BabyBear> for DigestAir {
    fn width(&self) -> usize {
        SPONGE_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder + AirBuilderWithPublicValues> Air<AB> for DigestAir {
    fn eval(&self, builder: &mut AB) {
        {
            let mut sub = SubAirBuilder::<AB, P24Sub, AB::Var>::new(builder, 0..P24_COLS);
            self.perm.eval(&mut sub);
        }
        let public: Vec<AB::Expr> = builder.public_values().iter().map(|&x| x.into()).collect();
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

        for i in 0..WIDTH {
            let expected: AB::Expr = if i < RATE {
                p[P_MASK + i].clone() * local[BLOCK + i].into()
            } else if i == WIDTH - 1 {
                p[P_TAG].clone()
            } else {
                AB::Expr::ZERO
            };
            builder.assert_zero(p[P_FIRST].clone() * (lc.inputs[i].into() - expected));
        }
        // the first row never continues, so the wrap-around pair needs no selector
        for i in 0..WIDTH {
            let carried: AB::Expr = output(lc, i).into();
            let expected: AB::Expr = if i < RATE {
                let m = pn[P_MASK + i].clone();
                m.clone() * next[BLOCK + i].into() + (AB::Expr::ONE - m) * carried
            } else {
                carried
            };
            builder.assert_zero(pn[P_CONT].clone() * (nc.inputs[i].into() - expected));
        }
        for i in 0..RATE {
            let mut msg: Vec<AB::Expr> = if self.tagged { vec![p[P_CHILD + i].clone()] } else { Vec::new() };
            msg.extend([p[P_POS + i].clone(), local[BLOCK + i].into()]);
            // the count slot is absorbed but not looked up
            let mult = if i == 0 { p[P_MASK].clone() - p[P_COUNT].clone() } else { p[P_MASK + i].clone() };
            builder.push_interaction(self.bus, msg, mult, 1);
        }
        if self.count {
            builder.assert_zero(p[P_COUNT].clone() * (local[BLOCK].into() - public[DIGEST].clone()));
        }
        for (j, pv) in public.into_iter().enumerate().take(DIGEST) {
            builder.assert_zero(p[P_LAST].clone() * (output(lc, j).into() - pv));
        }
    }
}

/// Main trace of [`DigestAir`] for the absorbed values (the count first for a root, then all
/// children's values in order) and the digest.
pub fn digest_trace(tag: u32, values: &[BabyBear]) -> (RowMajorMatrix<BabyBear>, [BabyBear; DIGEST]) {
    assert!(!values.is_empty(), "a digest of no public values");
    let (trace, digests) = sponge_trace(&[SpongeHash { tag: domain(tag, values.len()), input: values.to_vec() }], log_rows(tag, values.len()));
    debug_assert_eq!(digests[0], tagged_digest(tag, values));
    (trace, digests[0])
}
