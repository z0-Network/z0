//! Narrow layouts of the sponge and digest-bytes AIRs (circuit revision 2, suite `pa2-d2n-pqzk`).
//!
//! The sponge holds the rate in bytes: `pre = in XOR block` is one lookup per byte into the byte
//! XOR table, which also range-checks the bytes. The row layout of a shape is fixed, so each
//! row's instance, block, flags and block byte sources (frames, padding, looked-up bytes) are
//! preprocessed and the sponge builds its blocks itself: no assembler AIR and no BLOCK bus.
//!
//! BYTE multiplicities are static lookup counts, so they sit in the preprocessed traces.

use std::sync::Arc;

use openvm_circuit_primitives::bitwise_op_lookup::{BitwiseOperationLookupBus, BitwiseOperationLookupChip};
use openvm_stark_backend::{
    interaction::{InteractionBuilder, LookupBus, PermutationCheckBus},
    p3_air::{Air, AirBuilder, AirBuilderWithPublicValues, BaseAir, BaseAirWithPublicValues, PairBuilder},
    p3_field::{Field, PrimeCharacteristicRing, PrimeField64},
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    PartitionedBaseAir,
};

use crate::{
    bus::{BIT_BUS, BYTE_BUS, KECCAK_STATE_BUS, OUT_BUS},
    bytes::{Prep, PUB_W},
    merkle::DIG,
    keccakf::STATE_LIMBS,
    sponge::SpongeRow,
};

/// The byte XOR / range table's bus, shared with the AES AIRs.
pub fn xor_bus() -> BitwiseOperationLookupBus {
    BitwiseOperationLookupBus::new(crate::aes_air::XOR_BUS)
}

pub type XorChip = Arc<BitwiseOperationLookupChip<8>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NarrowLayout {
    pub rate_lanes: usize,
}

impl NarrowLayout {
    pub const BLOCK: usize = 0;
    pub const P_PERM_ID: usize = 0;
    pub const P_IS_REAL: usize = 1;
    pub const P_IS_FIRST: usize = 2;
    pub const P_INST: usize = 3;
    pub const P_BLK: usize = 4;
    pub const P_OUT_MULT: usize = 5;
    pub const P_SRC: usize = 6;
    pub fn rb(&self) -> usize {
        8 * self.rate_lanes
    }
    pub fn input(&self) -> usize {
        Self::BLOCK + self.rb()
    }
    pub fn pre(&self) -> usize {
        self.input() + self.rb()
    }
    pub fn in_cap(&self) -> usize {
        self.pre() + self.rb()
    }
    pub fn post(&self) -> usize {
        self.in_cap() + 4 * (25 - self.rate_lanes)
    }
    pub fn width(&self) -> usize {
        self.post() + STATE_LIMBS
    }
    pub fn prep_width(&self) -> usize {
        Self::P_SRC + 5 * self.rb()
    }
}

/// Narrow sponge. Every row's place in the program is preprocessed: perm id, instance, block,
/// output multiplicity, and per block byte `(is_const, value, look, obj, off)` as the launch
/// assembler has it (squeeze rows: constant zero). Main: `block`, `in`, `pre` (bytes),
/// `in_cap`, `post` (u16 limbs).
#[derive(Clone, Debug)]
pub struct NarrowSpongeAir {
    pub layout: NarrowLayout,
    pub prep: Prep,
    /// Every row is a Keccak-f instance of the proof's Keccak GKR (linked by the keys through
    /// [`NarrowSpongeAir::keccak_link`]) instead of a send to the Keccak-f AIRs.
    pub gkr: bool,
}

impl NarrowSpongeAir {
    /// Limb columns of the input and output states of a row: `(column, coefficient)` terms per
    /// 16-bit limb, as the Keccak-f sends read them.
    pub fn keccak_limbs(&self) -> (Vec<Vec<(u32, u32)>>, Vec<Vec<(u32, u32)>>) {
        let l = self.layout;
        let r = l.rate_lanes;
        let c = |x: usize| x as u32;
        let pre = (0..STATE_LIMBS)
            .map(|i| {
                if i < 4 * r {
                    vec![(c(l.pre() + 2 * i), 1), (c(l.pre() + 2 * i + 1), 256)]
                } else {
                    vec![(c(l.in_cap() + i - 4 * r), 1)]
                }
            })
            .collect();
        let post = (0..STATE_LIMBS).map(|i| vec![(c(l.post() + i), 1)]).collect();
        (pre, post)
    }
}

impl<F: Field> BaseAirWithPublicValues<F> for NarrowSpongeAir {}
impl<F: Field> PartitionedBaseAir<F> for NarrowSpongeAir {}
impl<F: Field> BaseAir<F> for NarrowSpongeAir {
    fn width(&self) -> usize {
        self.layout.width()
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        Some(self.prep.matrix())
    }
}

fn limb<E: PrimeCharacteristicRing>(lo: E, hi: E) -> E {
    lo + hi * E::from_u32(256)
}

impl<AB: InteractionBuilder + PairBuilder> Air<AB> for NarrowSpongeAir {
    fn eval(&self, builder: &mut AB) {
        type L = NarrowLayout;
        let l = self.layout;
        let (r, rb) = (l.rate_lanes, l.rb());
        let prep = builder.preprocessed();
        let p: Vec<AB::Expr> = prep.row_slice(0).unwrap().iter().map(|&x| x.into()).collect();
        let pn: Vec<AB::Expr> = prep.row_slice(1).unwrap().iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let (local, next) = (main.row_slice(0).unwrap(), main.row_slice(1).unwrap());
        let local: &[AB::Var] = &local;
        let next: &[AB::Var] = &next;
        let v = |row: &[AB::Var], c: usize| -> AB::Expr { row[c].into() };
        let one = AB::Expr::ONE;
        let is_real = p[L::P_IS_REAL].clone();
        let is_first = p[L::P_IS_FIRST].clone();

        let bytes = LookupBus::new(BYTE_BUS);
        for i in 0..rb {
            let q = L::P_SRC + 5 * i;
            let b = v(local, L::BLOCK + i);
            builder.assert_zero(p[q].clone() * (b.clone() - p[q + 1].clone()));
            bytes.lookup_key(builder, [p[q + 3].clone(), p[q + 4].clone(), b], p[q + 2].clone());
        }

        // Bytes are range-checked by the XOR lookup on real rows, so a sum of at most 168 of them
        // is zero exactly when every one is.
        let input = (0..rb).fold(AB::Expr::ZERO, |a, i| a + v(local, l.input() + i));
        builder.assert_zero(is_first.clone() * input);
        for i in 0..4 * (25 - r) {
            builder.assert_zero(is_first.clone() * v(local, l.in_cap() + i));
        }
        let cont = one - pn[L::P_IS_FIRST].clone();
        for j in 0..4 * r {
            let nxt = limb(v(next, l.input() + 2 * j), v(next, l.input() + 2 * j + 1));
            builder.when_transition().assert_zero(cont.clone() * (nxt - v(local, l.post() + j)));
        }
        for i in 0..4 * (25 - r) {
            builder
                .when_transition()
                .assert_zero(cont.clone() * (v(next, l.in_cap() + i) - v(local, l.post() + 4 * r + i)));
        }

        let xor = xor_bus();
        for i in 0..rb {
            xor.send_xor(v(local, l.input() + i), v(local, L::BLOCK + i), v(local, l.pre() + i))
                .eval(builder, is_real.clone());
        }

        let id = p[L::P_PERM_ID].clone();
        let pre = (0..STATE_LIMBS).map(|i| -> AB::Expr {
            if i < 4 * r {
                limb(v(local, l.pre() + 2 * i), v(local, l.pre() + 2 * i + 1))
            } else {
                v(local, l.in_cap() + i - 4 * r)
            }
        });
        if !self.gkr {
            let keccak = PermutationCheckBus::new(KECCAK_STATE_BUS);
            keccak.send(builder, [AB::Expr::ZERO, id.clone()].into_iter().chain(pre), is_real.clone());
            let post = (0..STATE_LIMBS).map(|i| v(local, l.post() + i));
            keccak.send(builder, [AB::Expr::ONE, id].into_iter().chain(post), is_real);
        }

        LookupBus::new(OUT_BUS).add_key_with_lookups(
            builder,
            [p[L::P_INST].clone(), p[L::P_BLK].clone()].into_iter().chain((0..4 * r).map(|i| v(local, l.post() + i))),
            p[L::P_OUT_MULT].clone(),
        );
    }
}

/// Narrow sponge trace of `height` rows: `rows` in program order, then padding rows that chain
/// from the last output with a zero block. The XOR lookups of the real rows are counted in `xor`.
/// With `gkr` the padding rows are Keccak-f instances too: their output is Keccak-f of their input.
pub fn narrow_sponge_trace<F: PrimeField64>(
    layout: NarrowLayout,
    rows: &[SpongeRow],
    height: usize,
    xor: &BitwiseOperationLookupChip<8>,
    gkr: bool,
) -> RowMajorMatrix<F> {
    let (w, r, rb) = (layout.width(), layout.rate_lanes, layout.rb());
    let mut values = F::zero_vec(w * height);
    let mut prev = [0u64; 25];
    for (idx, row) in values.chunks_exact_mut(w).enumerate() {
        let real = idx < rows.len();
        let (block, in_state, post) = if real {
            (rows[idx].block.clone(), rows[idx].in_state, rows[idx].post)
        } else {
            (vec![0; rb], prev, if gkr { crate::keccakf::keccakf_native(&prev) } else { [0; 25] })
        };
        for i in 0..rb {
            let a = (in_state[i / 8] >> (8 * (i % 8))) as u8;
            let b = block[i];
            row[NarrowLayout::BLOCK + i] = F::from_u8(b);
            row[layout.input() + i] = F::from_u8(a);
            row[layout.pre() + i] = F::from_u8(a ^ b);
            if real {
                xor.request_xor(a as u32, b as u32);
            }
        }
        for lane in r..25 {
            for j in 0..4 {
                row[layout.in_cap() + 4 * (lane - r) + j] = F::from_u64((in_state[lane] >> (16 * j)) & 0xffff);
            }
        }
        for lane in 0..25 {
            for j in 0..4 {
                row[layout.post() + 4 * lane + j] = F::from_u64((post[lane] >> (16 * j)) & 0xffff);
            }
        }
        prev = post;
    }
    RowMajorMatrix::new(values, w)
}

/// Sponge output block -> bytes. Preprocessed `[is_real, inst, blk, obj, base, mult (rate_bytes)]`;
/// main `[byte (rate_bytes)]`.
#[derive(Clone, Debug)]
pub struct NarrowDigestBytesAir {
    pub rate_lanes: usize,
    pub prep: Prep,
}
impl<F: Field> BaseAirWithPublicValues<F> for NarrowDigestBytesAir {}
impl<F: Field> PartitionedBaseAir<F> for NarrowDigestBytesAir {}
impl<F: Field> BaseAir<F> for NarrowDigestBytesAir {
    fn width(&self) -> usize {
        8 * self.rate_lanes
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        Some(self.prep.matrix())
    }
}
impl<AB: InteractionBuilder + PairBuilder> Air<AB> for NarrowDigestBytesAir {
    fn eval(&self, builder: &mut AB) {
        let rb = 8 * self.rate_lanes;
        let prep = builder.preprocessed();
        let p = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = p.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let m = main.row_slice(0).unwrap();
        let m: Vec<AB::Expr> = m.iter().map(|&x| x.into()).collect();
        let is_real = p[0].clone();
        let xor = xor_bus();
        for j in 0..rb / 2 {
            xor.send_range(m[2 * j].clone(), m[2 * j + 1].clone()).eval(builder, is_real.clone());
        }
        let limbs = (0..rb / 2).map(|j| limb(m[2 * j].clone(), m[2 * j + 1].clone()));
        LookupBus::new(OUT_BUS).lookup_key(builder, [p[1].clone(), p[2].clone()].into_iter().chain(limbs), is_real.clone());
        let bytes = LookupBus::new(BYTE_BUS);
        for i in 0..rb {
            let mult = p[5 + i].clone();
            bytes.add_key_with_lookups(builder, [p[3].clone(), p[4].clone() + AB::Expr::from_usize(i), m[i].clone()], mult);
        }
    }
}

// ------------------------------------------------------------------------------------------
// Byte providers with their multiplicities in the preprocessed trace. A BYTE multiplicity is the
// number of lookups of `(obj, off)` in the program, a constant of the shape, so the key pins it
// and the proof carries no column for it.

/// Private bytes. Preprocessed `[is_real, obj, off, mult]`; main `[byte]`, range-checked by the
/// byte table.
#[derive(Clone, Debug)]
pub struct NarrowBlobAir {
    pub prep: Prep,
}
impl<F: Field> BaseAirWithPublicValues<F> for NarrowBlobAir {}
impl<F: Field> PartitionedBaseAir<F> for NarrowBlobAir {}
impl<F: Field> BaseAir<F> for NarrowBlobAir {
    fn width(&self) -> usize {
        1
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        Some(self.prep.matrix())
    }
}
impl<AB: InteractionBuilder + PairBuilder> Air<AB> for NarrowBlobAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let p = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = p.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let byte: AB::Expr = main.row_slice(0).unwrap()[0].into();
        xor_bus().send_range(byte.clone(), AB::Expr::ZERO).eval(builder, p[0].clone());
        LookupBus::new(BYTE_BUS).add_key_with_lookups(builder, [p[1].clone(), p[2].clone(), byte], p[3].clone());
    }
}

/// Public bytes, `PUB_W` per row as in [`crate::bytes::PublicBytesAir`], with the byte of cell
/// `(r, j)` the expression `sum_r sel_r * pv[r * PUB_W + j]` instead of a column. Preprocessed
/// `[obj_j, off_j, mult_j (j < PUB_W), sel_r (r < rows)]`; main one unused column.
#[derive(Clone, Debug)]
pub struct NarrowPublicBytesAir {
    pub keys: Vec<(u32, u32)>,
    pub mults: Vec<u32>,
}
impl NarrowPublicBytesAir {
    pub fn rows(&self) -> usize {
        self.keys.len().div_ceil(PUB_W).max(1)
    }
    pub fn height(&self) -> usize {
        self.rows().next_power_of_two()
    }
}
impl<F: Field> BaseAirWithPublicValues<F> for NarrowPublicBytesAir {
    fn num_public_values(&self) -> usize {
        self.keys.len()
    }
}
impl<F: Field> PartitionedBaseAir<F> for NarrowPublicBytesAir {}
impl<F: Field> BaseAir<F> for NarrowPublicBytesAir {
    fn width(&self) -> usize {
        1
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        let (rows, h) = (self.rows(), self.height());
        let pw = 3 * PUB_W + rows;
        let mut v = F::zero_vec(h * pw);
        for (i, (&(o, off), &mult)) in self.keys.iter().zip(&self.mults).enumerate() {
            let (r, j) = (i / PUB_W, i % PUB_W);
            v[r * pw + j] = F::from_u32(o);
            v[r * pw + PUB_W + j] = F::from_u32(off);
            v[r * pw + 2 * PUB_W + j] = F::from_u32(mult);
        }
        for r in 0..rows {
            v[r * pw + 3 * PUB_W + r] = F::ONE;
        }
        Some(RowMajorMatrix::new(v, pw))
    }
}
impl<AB: InteractionBuilder + AirBuilderWithPublicValues + PairBuilder> Air<AB> for NarrowPublicBytesAir {
    fn eval(&self, builder: &mut AB) {
        let n = self.keys.len();
        let rows = self.rows();
        let pvs: Vec<AB::Expr> = builder.public_values().iter().map(|&x| x.into()).collect();
        let prep = builder.preprocessed();
        let p = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = p.iter().map(|&x| x.into()).collect();
        let bus = LookupBus::new(BYTE_BUS);
        for j in 0..PUB_W {
            let byte = (0..rows)
                .filter(|r| r * PUB_W + j < n)
                .fold(AB::Expr::ZERO, |a, r| a + p[3 * PUB_W + r].clone() * pvs[r * PUB_W + j].clone());
            bus.add_key_with_lookups(builder, [p[j].clone(), p[PUB_W + j].clone(), byte], p[2 * PUB_W + j].clone());
        }
    }
}

/// Merkle level with the node bytes as expressions: preprocessed `[is_real, level, cur_obj,
/// sib_obj, out_obj, send_bit, mult_l[64], mult_r[64]]`, main `[bit, cur[64], sib[64]]`;
/// `left = cur + bit (sib - cur)`, `right = sib + bit (cur - sib)` (see [`crate::merkle::MerkleAir`]).
#[derive(Clone, Debug)]
pub struct NarrowMerkleAir {
    pub prep: Prep,
}
pub const NARROW_MERKLE_WIDTH: usize = 1 + 2 * DIG;
pub const NARROW_MERKLE_PREP: usize = 6 + 2 * DIG;
impl<F: Field> BaseAirWithPublicValues<F> for NarrowMerkleAir {}
impl<F: Field> PartitionedBaseAir<F> for NarrowMerkleAir {}
impl<F: Field> BaseAir<F> for NarrowMerkleAir {
    fn width(&self) -> usize {
        NARROW_MERKLE_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        Some(self.prep.matrix())
    }
}
impl<AB: InteractionBuilder + PairBuilder> Air<AB> for NarrowMerkleAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let p = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = p.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let m = main.row_slice(0).unwrap();
        let m: Vec<AB::Expr> = m.iter().map(|&x| x.into()).collect();
        let (is_real, level, cur_obj, sib_obj, out_obj, send_bit) =
            (p[0].clone(), p[1].clone(), p[2].clone(), p[3].clone(), p[4].clone(), p[5].clone());
        let bit = m[0].clone();
        builder.assert_bool(bit.clone());
        let bus = LookupBus::new(BYTE_BUS);
        for i in 0..DIG {
            let (cur, sib) = (m[1 + i].clone(), m[1 + DIG + i].clone());
            let left = cur.clone() + bit.clone() * (sib.clone() - cur.clone());
            let right = sib.clone() + bit.clone() * (cur.clone() - sib.clone());
            let off = AB::Expr::from_usize(i);
            bus.lookup_key(builder, [cur_obj.clone(), off.clone(), cur], is_real.clone());
            bus.lookup_key(builder, [sib_obj.clone(), off.clone(), sib], is_real.clone());
            bus.add_key_with_lookups(builder, [out_obj.clone(), off, left], p[6 + i].clone());
            bus.add_key_with_lookups(builder, [out_obj.clone(), AB::Expr::from_usize(DIG + i), right], p[6 + DIG + i].clone());
        }
        PermutationCheckBus::new(BIT_BUS).send(builder, [level, bit], send_bit);
    }
}
