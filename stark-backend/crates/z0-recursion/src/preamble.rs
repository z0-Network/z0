//! The transcript preamble (M5, plan 13.14): what the native verifier observes before the first
//! challenge, bound to the circuit and to its public values.
//!
//! The native preamble is the vk pre-hash, the common main commitment and, per AIR of the vk,
//! the presence flag (optional AIRs), the preprocessed commitment or the log height, the cached
//! commitments and the public values. For a circuit built for one vk and one proof shape:
//! * the vk pre-hash, the presence flags, the preprocessed commitments and the log heights are
//!   constants of the circuit (preprocessed), so the verifying key of the circuit pins the app
//!   verifying key and the shape;
//! * the public values of the app proof are the public values of [`PreambleAir`], in the order
//!   of the AIRs;
//! * the common main and cached commitments stay witness: `whir_hash::CommitAir` reads them at
//!   the same transcript positions and binds them to the opened trees.
//!
//! One row per bound element: the value is looked up at its transcript position and equals the
//! constant of the row or its public value.

use openvm_stark_backend::{
    interaction::{BusIndex, InteractionBuilder},
    keygen::types::MultiStarkVerifyingKey,
    p3_air::{Air, AirBuilderWithPublicValues, BaseAir, BaseAirWithPublicValues, PairBuilder},
    p3_field::PrimeCharacteristicRing,
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    PartitionedBaseAir, StarkProtocolConfig,
};
use p3_baby_bear::BabyBear;

use crate::poseidon2_24::DIGEST;

/// What binds one element of the preamble.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bound {
    /// A constant of the vk or of the proof shape.
    Const(BabyBear),
    /// Public value number `.0` of the app proof (all AIRs, in order).
    Public(usize),
    /// A commitment of the proof (common main, cached): bound to the opened trees elsewhere.
    Commitment,
}

/// The preamble of the native verifier for `mvk` and the given log heights (`None`: absent AIR),
/// element by element, from transcript position 0.
pub fn preamble_layout<SC>(mvk: &MultiStarkVerifyingKey<SC>, log_heights: &[Option<usize>]) -> Vec<Bound>
where
    SC: StarkProtocolConfig<F = BabyBear>,
    SC::Digest: Into<[BabyBear; DIGEST]> + Copy,
{
    assert_eq!(log_heights.len(), mvk.inner.per_air.len());
    let digest = |d: SC::Digest| -> Vec<Bound> { Into::<[BabyBear; DIGEST]>::into(d).into_iter().map(Bound::Const).collect() };
    let mut out = digest(mvk.pre_hash);
    out.extend([Bound::Commitment; DIGEST]);
    let mut public = 0;
    for (vk, h) in mvk.inner.per_air.iter().zip(log_heights) {
        assert!(h.is_some() || !vk.is_required, "a required AIR is absent");
        if !vk.is_required {
            out.push(Bound::Const(BabyBear::from_bool(h.is_some())));
        }
        if let Some(h) = *h {
            match &vk.preprocessed_data {
                Some(data) => out.extend(digest(data.commit)),
                None => out.push(Bound::Const(BabyBear::from_usize(h))),
            }
            out.extend(vec![Bound::Commitment; DIGEST * vk.params.width.cached_mains.len()]);
        }
        // Public values are observed for absent AIRs as well (the proof shape fixes their number).
        for _ in 0..vk.params.num_public_values {
            out.push(Bound::Public(public));
            public += 1;
        }
    }
    out
}

const P_ACTIVE: usize = 0;
const P_POS: usize = 1;
const P_IS_CONST: usize = 2;
const P_CONST: usize = 3;
const P_PUBLIC: usize = 4;

/// The preamble AIR for a layout: main one column (the element), preprocessed the position, the
/// constant and one selector per public value.
pub struct PreambleAir {
    transcript_bus: BusIndex,
    num_public: usize,
    /// In a node over proofs of one shape: the child, the first field of its transcript messages.
    child: Option<usize>,
    prep: RowMajorMatrix<BabyBear>,
}

impl PreambleAir {
    pub fn new(transcript_bus: BusIndex, layout: &[Bound]) -> Self {
        let bound: Vec<(usize, Bound)> = layout.iter().copied().enumerate().filter(|(_, b)| *b != Bound::Commitment).collect();
        let num_public = layout.iter().filter(|b| matches!(b, Bound::Public(_))).count();
        let width = P_PUBLIC + num_public;
        let rows = bound.len().next_power_of_two();
        let mut prep = vec![BabyBear::ZERO; rows * width];
        for (r, &(t, b)) in bound.iter().enumerate() {
            let p = &mut prep[r * width..(r + 1) * width];
            p[P_ACTIVE] = BabyBear::ONE;
            p[P_POS] = BabyBear::from_usize(t);
            match b {
                Bound::Const(c) => {
                    p[P_IS_CONST] = BabyBear::ONE;
                    p[P_CONST] = c;
                }
                Bound::Public(k) => p[P_PUBLIC + k] = BabyBear::ONE,
                Bound::Commitment => unreachable!(),
            }
        }
        Self { transcript_bus, num_public, child: None, prep: RowMajorMatrix::new(prep, width) }
    }

    /// The preamble of child `child` of a node whose other AIRs are `stacked::Stacked`.
    pub fn for_child(mut self, child: usize) -> Self {
        self.child = Some(child);
        self
    }
}

impl BaseAirWithPublicValues<BabyBear> for PreambleAir {
    fn num_public_values(&self) -> usize {
        self.num_public
    }
}
impl PartitionedBaseAir<BabyBear> for PreambleAir {}
impl BaseAir<BabyBear> for PreambleAir {
    fn width(&self) -> usize {
        1
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder + AirBuilderWithPublicValues> Air<AB> for PreambleAir {
    fn eval(&self, builder: &mut AB) {
        let public: Vec<AB::Expr> = builder.public_values().iter().map(|&x| x.into()).collect();
        let prep = builder.preprocessed();
        let pl = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let lr = main.row_slice(0).unwrap();
        let value: AB::Expr = lr[0].into();
        builder.assert_zero(p[P_IS_CONST].clone() * (value.clone() - p[P_CONST].clone()));
        for (k, pv) in public.into_iter().enumerate() {
            builder.assert_zero(p[P_PUBLIC + k].clone() * (value.clone() - pv));
        }
        let mut message: Vec<AB::Expr> = self.child.map(AB::Expr::from_usize).into_iter().collect();
        message.extend([p[P_POS].clone(), value]);
        builder.push_interaction(self.transcript_bus, message, p[P_ACTIVE].clone(), 1);
    }
}

/// Main trace of [`PreambleAir`] and its public values, from the transcript values.
pub fn preamble_trace(layout: &[Bound], values: &[BabyBear]) -> (RowMajorMatrix<BabyBear>, Vec<BabyBear>) {
    let bound: Vec<usize> = (0..layout.len()).filter(|&t| layout[t] != Bound::Commitment).collect();
    let mut trace = vec![BabyBear::ZERO; bound.len().next_power_of_two()];
    for (r, &t) in bound.iter().enumerate() {
        trace[r] = values[t];
    }
    let public = (0..layout.len()).filter(|&t| matches!(layout[t], Bound::Public(_))).map(|t| values[t]).collect();
    (RowMajorMatrix::new(trace, 1), public)
}

/// Adds the lookups of [`PreambleAir`] to the per-position counts.
pub fn add_lookups(layout: &[Bound], k: &mut [u32]) {
    for (t, b) in layout.iter().enumerate() {
        if *b != Bound::Commitment {
            k[t] += 1;
        }
    }
}
