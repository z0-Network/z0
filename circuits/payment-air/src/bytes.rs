//! Byte-level AIRs on the BYTE lookup bus `(obj, offset, byte)`:
//!
//! * [`BlobAir`]: private witness bytes, one per row, range-checked by 8 bit columns;
//!   `(obj, offset)` preprocessed.
//! * [`PublicBytesAir`]: one row, each column equal to a public value.
//! * [`DigestBytesAir`]: sponge output blocks as bytes: looks up OUT `(inst, blk, limbs)` and
//!   provides `(obj, base + i, byte i)`; bits range-check the bytes.
//! * [`EqAir`]: byte equality of two objects (e.g. computed root = public anchor).

use openvm_stark_backend::{
    interaction::{InteractionBuilder, LookupBus},
    p3_air::{Air, AirBuilderWithPublicValues, BaseAir, BaseAirWithPublicValues, PairBuilder},
    p3_field::{Field, PrimeCharacteristicRing},
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    PartitionedBaseAir,
};

use crate::{
    bus::{BYTE_BUS, OUT_BUS},
    sponge::pow2,
};

/// Preprocessed columns stored as u32 rows.
#[derive(Clone, Debug)]
pub struct Prep {
    pub width: usize,
    pub values: Vec<u32>,
}

impl Prep {
    pub fn new(width: usize) -> Self {
        Self { width, values: Vec::new() }
    }
    pub fn push(&mut self, row: &[u32]) {
        assert_eq!(row.len(), self.width);
        self.values.extend_from_slice(row);
    }
    pub fn height(&self) -> usize {
        self.values.len() / self.width
    }
    /// Pad with zero rows to a power of two (zero = not real).
    pub fn padded(mut self) -> Self {
        let h = self.height().next_power_of_two().max(1);
        self.values.resize(h * self.width, 0);
        self
    }
    pub fn matrix<F: Field>(&self) -> RowMajorMatrix<F> {
        RowMajorMatrix::new(self.values.iter().map(|&v| F::from_u32(v)).collect(), self.width)
    }
}

fn byte_key<AB: InteractionBuilder>(
    builder: &mut AB,
    obj: AB::Expr,
    off: AB::Expr,
    byte: AB::Expr,
    mult: AB::Expr,
) {
    LookupBus::new(BYTE_BUS).add_key_with_lookups(builder, [obj, off, byte], mult);
}

/// Private bytes. Preprocessed `[is_real, obj, off]`; main `[bit0..bit7, mult]`.
#[derive(Clone, Debug)]
pub struct BlobAir {
    pub prep: Prep,
}
impl<F: Field> BaseAirWithPublicValues<F> for BlobAir {}
impl<F: Field> PartitionedBaseAir<F> for BlobAir {}
impl<F: Field> BaseAir<F> for BlobAir {
    fn width(&self) -> usize {
        9
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        Some(self.prep.matrix())
    }
}
impl<AB: InteractionBuilder + PairBuilder> Air<AB> for BlobAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let p = prep.row_slice(0).unwrap();
        let (is_real, obj, off): (AB::Expr, AB::Expr, AB::Expr) = (p[0].into(), p[1].into(), p[2].into());
        drop(p);
        let main = builder.main();
        let m = main.row_slice(0).unwrap();
        let m: Vec<AB::Expr> = m.iter().map(|&x| x.into()).collect();
        for t in 0..8 {
            builder.assert_bool(m[t].clone());
        }
        let byte = (0..8).fold(AB::Expr::ZERO, |acc, t| acc + m[t].clone() * pow2::<AB::Expr>(t));
        builder.assert_zero(m[8].clone() * (AB::Expr::ONE - is_real));
        byte_key(builder, obj, off, byte, m[8].clone());
    }
}

/// Public bytes, `PUB_W` per row: cell `(r, j)` holds public value `r*PUB_W + j` with key
/// `keys[r*PUB_W + j]` (cells past the end: value 0, object 0, never looked up).
/// Preprocessed `[obj_j, off_j (j < PUB_W), sel_r (r < rows)]` with `sel` one-hot on the real rows;
/// main `[byte_j, mult_j]`; constraint `byte_j = sum_r sel_r * pv[r*PUB_W + j]`. (A single wide row
/// would put thousands of interactions in one AIR.)
#[derive(Clone, Debug)]
pub struct PublicBytesAir {
    pub keys: Vec<(u32, u32)>,
}
pub const PUB_W: usize = 256;
impl PublicBytesAir {
    pub fn rows(&self) -> usize {
        self.keys.len().div_ceil(PUB_W).max(1)
    }
    pub fn height(&self) -> usize {
        self.rows().next_power_of_two()
    }
    /// Main trace: bytes and key multiplicities.
    pub fn trace<F: Field>(&self, vals: &[F], mult: &dyn Fn(u32, u32) -> F) -> RowMajorMatrix<F> {
        let mut m = F::zero_vec(self.height() * 2 * PUB_W);
        for (i, (&v, &(o, off))) in vals.iter().zip(&self.keys).enumerate() {
            let (r, j) = (i / PUB_W, i % PUB_W);
            m[r * 2 * PUB_W + j] = v;
            m[r * 2 * PUB_W + PUB_W + j] = mult(o, off);
        }
        RowMajorMatrix::new(m, 2 * PUB_W)
    }
}
impl<F: Field> BaseAirWithPublicValues<F> for PublicBytesAir {
    fn num_public_values(&self) -> usize {
        self.keys.len()
    }
}
impl<F: Field> PartitionedBaseAir<F> for PublicBytesAir {}
impl<F: Field> BaseAir<F> for PublicBytesAir {
    fn width(&self) -> usize {
        2 * PUB_W
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        let (rows, h) = (self.rows(), self.height());
        let pw = 2 * PUB_W + rows;
        let mut v = F::zero_vec(h * pw);
        for (i, &(o, off)) in self.keys.iter().enumerate() {
            let (r, j) = (i / PUB_W, i % PUB_W);
            v[r * pw + j] = F::from_u32(o);
            v[r * pw + PUB_W + j] = F::from_u32(off);
        }
        for r in 0..rows {
            v[r * pw + 2 * PUB_W + r] = F::ONE;
        }
        Some(RowMajorMatrix::new(v, pw))
    }
}
impl<AB: InteractionBuilder + AirBuilderWithPublicValues + PairBuilder> Air<AB> for PublicBytesAir {
    fn eval(&self, builder: &mut AB) {
        let n = self.keys.len();
        let rows = self.rows();
        let pvs: Vec<AB::Expr> = builder.public_values().iter().map(|&x| x.into()).collect();
        let prep = builder.preprocessed();
        let p = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = p.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let m = main.row_slice(0).unwrap();
        let m: Vec<AB::Expr> = m.iter().map(|&x| x.into()).collect();
        for j in 0..PUB_W {
            let want = (0..rows)
                .filter(|r| r * PUB_W + j < n)
                .fold(AB::Expr::ZERO, |a, r| a + p[2 * PUB_W + r].clone() * pvs[r * PUB_W + j].clone());
            builder.assert_eq(m[j].clone(), want);
            byte_key(builder, p[j].clone(), p[PUB_W + j].clone(), m[j].clone(), m[PUB_W + j].clone());
        }
    }
}

/// Sponge output block -> bytes. Preprocessed `[is_real, inst, blk, obj, base]`;
/// main `[bits (8 * rate_bytes), mult (rate_bytes)]`.
#[derive(Clone, Debug)]
pub struct DigestBytesAir {
    pub rate_lanes: usize,
    pub prep: Prep,
}
impl DigestBytesAir {
    fn rb(&self) -> usize {
        8 * self.rate_lanes
    }
}
impl<F: Field> BaseAirWithPublicValues<F> for DigestBytesAir {}
impl<F: Field> PartitionedBaseAir<F> for DigestBytesAir {}
impl<F: Field> BaseAir<F> for DigestBytesAir {
    fn width(&self) -> usize {
        9 * self.rb()
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        Some(self.prep.matrix())
    }
}
impl<AB: InteractionBuilder + PairBuilder> Air<AB> for DigestBytesAir {
    fn eval(&self, builder: &mut AB) {
        let rb = self.rb();
        let prep = builder.preprocessed();
        let p = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = p.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let m = main.row_slice(0).unwrap();
        let m: Vec<AB::Expr> = m.iter().map(|&x| x.into()).collect();
        let is_real = p[0].clone();
        for i in 0..8 * rb {
            builder.assert_bool(m[i].clone());
        }
        let limbs = (0..rb / 2).map(|j| {
            (0..16).fold(AB::Expr::ZERO, |acc, k| acc + m[16 * j + k].clone() * pow2::<AB::Expr>(k))
        });
        LookupBus::new(OUT_BUS).lookup_key(
            builder,
            [p[1].clone(), p[2].clone()].into_iter().chain(limbs),
            is_real.clone(),
        );
        for i in 0..rb {
            let byte = (0..8).fold(AB::Expr::ZERO, |acc, t| acc + m[8 * i + t].clone() * pow2::<AB::Expr>(t));
            let mult = m[8 * rb + i].clone();
            builder.assert_zero(mult.clone() * (AB::Expr::ONE - is_real.clone()));
            byte_key(builder, p[3].clone(), p[4].clone() + AB::Expr::from_usize(i), byte, mult);
        }
    }
}

/// Byte equality. Preprocessed `[is_real, obj_a, obj_b, off_a, off_b]`; main `[byte]`.
#[derive(Clone, Debug)]
pub struct EqAir {
    pub prep: Prep,
}
impl<F: Field> BaseAirWithPublicValues<F> for EqAir {}
impl<F: Field> PartitionedBaseAir<F> for EqAir {}
impl<F: Field> BaseAir<F> for EqAir {
    fn width(&self) -> usize {
        1
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        Some(self.prep.matrix())
    }
}
impl<AB: InteractionBuilder + PairBuilder> Air<AB> for EqAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let p = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = p.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let m = main.row_slice(0).unwrap();
        let byte: AB::Expr = m[0].into();
        drop(m);
        let bus = LookupBus::new(BYTE_BUS);
        bus.lookup_key(builder, [p[1].clone(), p[3].clone(), byte.clone()], p[0].clone());
        bus.lookup_key(builder, [p[2].clone(), p[4].clone(), byte], p[0].clone());
    }
}

/// Constant bytes. Preprocessed `[is_real, obj, off, value]`; main `[unused]`. Looks up
/// `(obj, off, value)` on BYTE: the object byte must equal the constant.
#[derive(Clone, Debug)]
pub struct ConstAir {
    pub prep: Prep,
}
impl<F: Field> BaseAirWithPublicValues<F> for ConstAir {}
impl<F: Field> PartitionedBaseAir<F> for ConstAir {}
impl<F: Field> BaseAir<F> for ConstAir {
    fn width(&self) -> usize {
        1
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        Some(self.prep.matrix())
    }
}
impl<AB: InteractionBuilder + PairBuilder> Air<AB> for ConstAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let p = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = p.iter().map(|&x| x.into()).collect();
        LookupBus::new(BYTE_BUS).lookup_key(builder, [p[1].clone(), p[2].clone(), p[3].clone()], p[0].clone());
    }
}
