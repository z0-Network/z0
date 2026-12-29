//! Merkle path AIRs (membership tree and origin tree share them).
//!
//! [`MerkleAir`]: one row per level. Preprocessed `[is_real, level, cur_obj, sib_obj, out_obj,
//! send_bit]`. Main `[bit, cur[64], sib[64], left[64], right[64], mult_l[64], mult_r[64]]`.
//! Looks up the current digest and the sibling on BYTE, orders them by the index bit and provides
//! the 128-byte node object `out_obj` = left || right, which the assembler frames into the node
//! hash message (with the chain id, and for the origin tree the version and the level).
//!
//! [`IndexAir`]: origin tree only. One row receiving the 32 index bits `(level, bit)` on BIT and
//! checking `index < count` against the public count bits `c_0..c_32` (count <= 2^32).

use openvm_stark_backend::{
    interaction::{InteractionBuilder, LookupBus, PermutationCheckBus},
    p3_air::{Air, AirBuilderWithPublicValues, BaseAir, BaseAirWithPublicValues, PairBuilder},
    p3_field::{Field, PrimeCharacteristicRing},
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    PartitionedBaseAir,
};

use crate::{
    bus::{BIT_BUS, BYTE_BUS},
    bytes::Prep,
};

pub const DIG: usize = 64;
pub const MERKLE_WIDTH: usize = 1 + 6 * DIG;
pub const M_BIT: usize = 0;
pub const M_CUR: usize = 1;
pub const M_SIB: usize = 1 + DIG;
pub const M_LEFT: usize = 1 + 2 * DIG;
pub const M_RIGHT: usize = 1 + 3 * DIG;
pub const M_MULT_L: usize = 1 + 4 * DIG;
pub const M_MULT_R: usize = 1 + 5 * DIG;

#[derive(Clone, Debug)]
pub struct MerkleAir {
    pub prep: Prep,
}
impl<F: Field> BaseAirWithPublicValues<F> for MerkleAir {}
impl<F: Field> PartitionedBaseAir<F> for MerkleAir {}
impl<F: Field> BaseAir<F> for MerkleAir {
    fn width(&self) -> usize {
        MERKLE_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        Some(self.prep.matrix())
    }
}
impl<AB: InteractionBuilder + PairBuilder> Air<AB> for MerkleAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let p = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = p.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let m = main.row_slice(0).unwrap();
        let m: Vec<AB::Expr> = m.iter().map(|&x| x.into()).collect();
        let (is_real, level, cur_obj, sib_obj, out_obj, send_bit) =
            (p[0].clone(), p[1].clone(), p[2].clone(), p[3].clone(), p[4].clone(), p[5].clone());
        let bit = m[M_BIT].clone();
        builder.assert_bool(bit.clone());
        let bus = LookupBus::new(BYTE_BUS);
        for i in 0..DIG {
            let (cur, sib) = (m[M_CUR + i].clone(), m[M_SIB + i].clone());
            let (left, right) = (m[M_LEFT + i].clone(), m[M_RIGHT + i].clone());
            builder.assert_eq(left.clone(), cur.clone() + bit.clone() * (sib.clone() - cur.clone()));
            builder.assert_eq(right.clone(), sib.clone() + bit.clone() * (cur.clone() - sib.clone()));
            let off = AB::Expr::from_usize(i);
            bus.lookup_key(builder, [cur_obj.clone(), off.clone(), cur], is_real.clone());
            bus.lookup_key(builder, [sib_obj.clone(), off.clone(), sib], is_real.clone());
            let (ml, mr) = (m[M_MULT_L + i].clone(), m[M_MULT_R + i].clone());
            builder.assert_zero(ml.clone() * (AB::Expr::ONE - is_real.clone()));
            builder.assert_zero(mr.clone() * (AB::Expr::ONE - is_real.clone()));
            bus.add_key_with_lookups(builder, [out_obj.clone(), off, left], ml);
            bus.add_key_with_lookups(builder, [out_obj.clone(), AB::Expr::from_usize(DIG + i), right], mr);
        }
        PermutationCheckBus::new(BIT_BUS).send(builder, [level, bit], send_bit);
    }
}

pub const INDEX_BITS: usize = 32;

/// Row per origin path: preprocessed `[real, label_base]`, main `[b_0..b_31, s_0..s_31]`, public
/// values `c_0..c_32` (count bits, LSB first). `s_l` = [low l+1 bits of index < low l+1 bits of
/// count]. Receives BIT `(label_base + l, b_l)` (the path's Merkle levels send with that label).
#[derive(Clone, Debug)]
pub struct IndexAir {
    pub prep: Prep,
}
impl<F: Field> BaseAirWithPublicValues<F> for IndexAir {
    fn num_public_values(&self) -> usize {
        INDEX_BITS + 1
    }
}
impl<F: Field> PartitionedBaseAir<F> for IndexAir {}
impl<F: Field> BaseAir<F> for IndexAir {
    fn width(&self) -> usize {
        2 * INDEX_BITS
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        Some(self.prep.matrix())
    }
}
impl<AB: InteractionBuilder + AirBuilderWithPublicValues + PairBuilder> Air<AB> for IndexAir {
    fn eval(&self, builder: &mut AB) {
        let c: Vec<AB::Expr> = builder.public_values().iter().map(|&x| x.into()).collect();
        let prep = builder.preprocessed();
        let pr = prep.row_slice(0).unwrap();
        let (real, label): (AB::Expr, AB::Expr) = (pr[0].into(), pr[1].into());
        drop(pr);
        let main = builder.main();
        let m = main.row_slice(0).unwrap();
        let m: Vec<AB::Expr> = m.iter().map(|&x| x.into()).collect();
        let one = AB::Expr::ONE;
        for l in 0..=INDEX_BITS {
            builder.assert_bool(c[l].clone());
        }
        for l in 0..INDEX_BITS {
            let (b, s) = (m[l].clone(), m[INDEX_BITS + l].clone());
            builder.assert_bool(b.clone());
            let lt = c[l].clone() * (one.clone() - b.clone());
            let eq = one.clone() - b.clone() - c[l].clone() + b.clone() * c[l].clone() * AB::Expr::TWO;
            let prev = if l == 0 { AB::Expr::ZERO } else { m[INDEX_BITS + l - 1].clone() };
            builder.assert_eq(s, lt + eq * prev);
            // count <= 2^32: if bit 32 is set all lower bits are zero
            builder.assert_zero(c[INDEX_BITS].clone() * c[l].clone());
            PermutationCheckBus::new(BIT_BUS).receive(builder, [label.clone() + AB::Expr::from_usize(l), b], real.clone());
        }
        let s_last = m[2 * INDEX_BITS - 1].clone();
        let top = c[INDEX_BITS].clone();
        builder.assert_zero(real * (one.clone() - (top.clone() + s_last.clone() - top * s_last)));
    }
}
