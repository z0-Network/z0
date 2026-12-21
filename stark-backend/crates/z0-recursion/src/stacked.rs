//! Many proofs of one shape verified by one set of AIRs.
//!
//! The verifier circuit of a proof shape is a list of AIRs whose preprocessed traces depend only
//! on the shape. A node over `k` proofs of the same shape can therefore run every AIR once, on
//! the `k` traces one below the other: [`Stacked`] wraps an AIR so that
//! * its preprocessed trace is the inner one repeated `k` times, with three more columns: the
//!   child index, and the first and last row of each child's block;
//! * the inner AIR sees the first and last row of its block as the first and last row of the
//!   trace, so no constraint relates two children (the transition selector is zero on the last
//!   row of every block);
//! * every interaction gets the child index as its first field, so the buses of two children
//!   never meet.
//!
//! Each child keeps its own public values, held by a preamble per child (see
//! `preamble::PreambleAir::for_child`), so the node pins the shared verifying key once and its
//! public values are the children's in order. The node's width, and so what its own verifier
//! pays per opened column and per constraint, does not grow with `k`.

use core::marker::PhantomData;

use openvm_stark_backend::{
    air_builders::sub::SubMatrixRowSlices,
    interaction::{BusIndex, Interaction, InteractionBuilder},
    p3_air::{Air, AirBuilder, BaseAir, BaseAirWithPublicValues, PairBuilder},
    p3_field::PrimeCharacteristicRing,
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    PartitionedBaseAir,
};
use p3_baby_bear::BabyBear;

/// The extra preprocessed columns after the inner ones.
const S_CHILD: usize = 0;
const S_FIRST: usize = 1;
const S_LAST: usize = 2;
pub const STACK_PREP_EXTRA: usize = 3;

/// `inner` run on `k` children, one block of rows each.
pub struct Stacked<A> {
    inner: A,
    k: usize,
    inner_prep_width: usize,
    prep: RowMajorMatrix<BabyBear>,
}

impl<A: BaseAir<BabyBear>> Stacked<A> {
    /// `k` must be a power of two, so the stacked height is one.
    pub fn new(inner: A, k: usize) -> Self {
        assert!(k.is_power_of_two(), "the number of children must be a power of two");
        let inner_prep = inner.preprocessed_trace();
        let (inner_prep_width, height) = match &inner_prep {
            Some(m) => (m.width(), m.height()),
            None => (0, 0),
        };
        assert!(height > 0, "a stacked AIR needs a preprocessed trace (it fixes the block height)");
        let w = inner_prep_width + STACK_PREP_EXTRA;
        let mut values = vec![BabyBear::ZERO; k * height * w];
        let m = inner_prep.unwrap();
        for c in 0..k {
            for r in 0..height {
                let row = &mut values[(c * height + r) * w..(c * height + r + 1) * w];
                row[..inner_prep_width].copy_from_slice(&m.values[r * inner_prep_width..(r + 1) * inner_prep_width]);
                row[inner_prep_width + S_CHILD] = BabyBear::from_usize(c);
                row[inner_prep_width + S_FIRST] = BabyBear::from_bool(r == 0);
                row[inner_prep_width + S_LAST] = BabyBear::from_bool(r == height - 1);
            }
        }
        Self { inner, k, inner_prep_width, prep: RowMajorMatrix::new(values, w) }
    }

    pub fn children(&self) -> usize {
        self.k
    }
}

impl<A: BaseAir<BabyBear>> BaseAirWithPublicValues<BabyBear> for Stacked<A> {}
impl<A: BaseAir<BabyBear>> PartitionedBaseAir<BabyBear> for Stacked<A> {}
impl<A: BaseAir<BabyBear>> BaseAir<BabyBear> for Stacked<A> {
    fn width(&self) -> usize {
        self.inner.width()
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB, A> Air<AB> for Stacked<A>
where
    AB: InteractionBuilder<F = BabyBear> + PairBuilder,
    A: BaseAir<BabyBear> + for<'b> Air<StackedBuilder<'b, AB>>,
{
    fn eval(&self, builder: &mut AB) {
        let (child, first, last) = {
            let prep = builder.preprocessed();
            let row = prep.row_slice(0).unwrap();
            let at = |c: usize| -> AB::Expr { row[self.inner_prep_width + c].into() };
            (at(S_CHILD), at(S_FIRST), at(S_LAST))
        };
        let mut sub = StackedBuilder { inner: builder, prep_width: self.inner_prep_width, child, first, last, _p: PhantomData };
        self.inner.eval(&mut sub);
    }
}

/// The builder the inner AIR of [`Stacked`] sees.
pub struct StackedBuilder<'a, AB: AirBuilder> {
    inner: &'a mut AB,
    prep_width: usize,
    child: AB::Expr,
    first: AB::Expr,
    last: AB::Expr,
    _p: PhantomData<AB>,
}

impl<AB: PairBuilder> AirBuilder for StackedBuilder<'_, AB> {
    type F = AB::F;
    type Expr = AB::Expr;
    type Var = AB::Var;
    type M = SubMatrixRowSlices<AB::M, AB::Var>;

    fn main(&self) -> Self::M {
        let m = self.inner.main();
        let w = m.width();
        SubMatrixRowSlices::new(m, 0..w)
    }

    fn is_first_row(&self) -> Self::Expr {
        self.first.clone()
    }

    fn is_last_row(&self) -> Self::Expr {
        self.last.clone()
    }

    fn is_transition_window(&self, size: usize) -> Self::Expr {
        assert_eq!(size, 2, "only two-row windows");
        AB::Expr::ONE - self.last.clone()
    }

    fn assert_zero<I: Into<Self::Expr>>(&mut self, x: I) {
        self.inner.assert_zero(x.into());
    }
}

impl<AB: PairBuilder> PairBuilder for StackedBuilder<'_, AB> {
    fn preprocessed(&self) -> Self::M {
        SubMatrixRowSlices::new(self.inner.preprocessed(), 0..self.prep_width)
    }
}

impl<AB: InteractionBuilder + PairBuilder> InteractionBuilder for StackedBuilder<'_, AB> {
    fn push_interaction<E: Into<Self::Expr>>(&mut self, bus_index: BusIndex, fields: impl IntoIterator<Item = E>, count: impl Into<Self::Expr>, count_weight: u32) {
        let fields: Vec<AB::Expr> = core::iter::once(self.child.clone()).chain(fields.into_iter().map(Into::into)).collect();
        self.inner.push_interaction(bus_index, fields, count, count_weight);
    }

    fn num_interactions(&self) -> usize {
        self.inner.num_interactions()
    }

    fn all_interactions(&self) -> &[Interaction<Self::Expr>] {
        self.inner.all_interactions()
    }
}

/// The main trace of a stacked AIR: the children's traces of one AIR, in order.
pub fn stack_traces(traces: &[&RowMajorMatrix<BabyBear>]) -> RowMajorMatrix<BabyBear> {
    let w = traces[0].width();
    let h = traces[0].height();
    assert!(traces.iter().all(|t| t.width() == w && t.height() == h), "children of one shape have traces of one size");
    assert!(traces.len().is_power_of_two());
    let mut values = Vec::with_capacity(traces.len() * h * w);
    for t in traces {
        values.extend_from_slice(&t.values);
    }
    RowMajorMatrix::new(values, w)
}
