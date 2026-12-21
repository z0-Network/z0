//! The final WHIR check (M5 step 1, plan 13.14): the last lines of the native `verify_whir`.
//!
//! With `t = k R` (all sumcheck rounds), the final polynomial `p` (`2^f` coefficients), the
//! sumcheck challenges `alpha_0 .. alpha_{t-1}` and the stacked-reduction point `u`:
//!
//! `claim == mobius_eq(u[..t], alpha) p_mle(u[t..]) + sum_points w eq(alpha[j..t], z^(2^l)) p(z^(2^L))`
//!
//! over the points `z` of every round `i` (`j = k (i + 1)`, `L = t - j`): the out-of-domain point
//! (weight `gamma_i`, not in the last round) and every query point (weight `gamma_i^(q+2)`).
//!
//! Four AIRs:
//! * [`FinalCoeffAir`]: the table of the final polynomial's coefficients, bound to the transcript;
//! * [`FinalHornerAir`]: `p(x)` by Horner's rule, one row per (point, coefficient);
//! * [`FinalPointAir`]: per point the squarings, the `eq` product, the weighted term and the
//!   running sum; its tail row compares with the claim;
//! * [`FinalMleAir`]: `mobius_eq(u[..t], alpha) p_mle(u[t..])`, the product as a chain and the
//!   multilinear evaluation as a binary tree of weights.
//!
//! Slots: with `Lmax = k (R - 1)`, slot `m < Lmax` pairs `alpha_{k+m}` with a power of `z`. A
//! point of round `i` uses the slots `m >= k i` and starts its powers there (`pw_{k i} = z`), so
//! the last power `pw_Lmax = z^(2^L)` is the evaluation point in every round.

use openvm_stark_backend::{
    interaction::{BusIndex, InteractionBuilder},
    p3_air::{Air, AirBuilder, BaseAir, BaseAirWithPublicValues, PairBuilder},
    p3_field::PrimeCharacteristicRing,
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    poly_common::{eval_eq_mle, eval_mle_evals_at_point, eval_mobius_eq_mle, horner_eval},
    PartitionedBaseAir, SystemParams,
};
use p3_baby_bear::BabyBear;

use crate::{
    ef10::{self, coeffs, Ef10, Ext, D},
    whir::{WhirLayout, WhirWitness},
};

/// The shape of the final check and the transcript positions it reads (absolute).
#[derive(Clone, Debug)]
pub struct FinalLayout {
    pub k: usize,
    pub rounds: usize,
    /// `t = k * rounds`.
    pub t: usize,
    /// `log2` of the final polynomial's length.
    pub f: usize,
    pub l_skip: usize,
    /// `Lmax = k (rounds - 1)`.
    pub lmax: usize,
    pub queries: Vec<usize>,
    /// `alpha_m`, `m < t`.
    pub t_alpha: Vec<usize>,
    /// `gamma_i`.
    pub t_gamma: Vec<usize>,
    /// The out-of-domain point of round `i < rounds - 1`.
    pub t_z0: Vec<usize>,
    /// Coefficient 0 of the final polynomial.
    pub t_final_poly: usize,
    /// `u_prism[j]`, `j <= n_stack`: the stacked reduction's challenges (`u_cube` is the powers
    /// `u_0^(2^i)`, `i < l_skip`, then `u_1 ..`).
    pub t_u: Vec<usize>,
}

impl FinalLayout {
    /// `total_width`: stacked columns of all commitments (the stacking openings are observed
    /// between the stacked reduction's challenges and WHIR).
    pub fn new(params: &SystemParams, layout: &WhirLayout, whir_start: usize, total_width: usize) -> Self {
        let k = layout.k_whir;
        let rounds = layout.rounds.len();
        let t = k * rounds;
        let n_stack = params.n_stack;
        assert!(t >= params.l_skip, "the final check expects t >= l_skip");
        assert_eq!(t + layout.log_final_poly_len, params.l_skip + n_stack);
        let openings = whir_start - total_width * D;
        // lambda, the univariate round, u_0, then n_stack x (s(1), s(2), u_j), then the openings.
        let t_u = (0..=n_stack).map(|j| openings - 3 * D * (n_stack - j) - D).collect();
        Self {
            k,
            rounds,
            t,
            f: layout.log_final_poly_len,
            l_skip: params.l_skip,
            lmax: k * (rounds - 1),
            queries: layout.rounds.iter().map(|r| r.num_queries).collect(),
            t_alpha: layout.rounds.iter().flat_map(|r| r.sumcheck.iter().map(|s| whir_start + s.2)).collect(),
            t_gamma: layout.rounds.iter().map(|r| whir_start + r.gamma).collect(),
            t_z0: layout.rounds.iter().filter_map(|r| r.commit_z0_y0.map(|c| whir_start + c.1)).collect(),
            t_final_poly: whir_start + layout.rounds[rounds - 1].final_poly.unwrap(),
            t_u,
        }
    }

    /// Points in total: per round the out-of-domain point (not in the last round) and the queries.
    pub fn num_points(&self) -> usize {
        self.queries.iter().sum::<usize>() + self.rounds - 1
    }

    /// Transcript position of `u_cube[i]` for `i = 0` and `i >= l_skip` (the others are squares).
    fn t_u_cube(&self, i: usize) -> usize {
        if i == 0 {
            self.t_u[0]
        } else {
            self.t_u[i + 1 - self.l_skip]
        }
    }

    /// The points in order: `(round, None)` for the out-of-domain point, `(round, Some(q))`.
    pub fn points(&self) -> Vec<(usize, Option<usize>)> {
        let mut out = Vec::with_capacity(self.num_points());
        for (i, &n) in self.queries.iter().enumerate() {
            if i + 1 < self.rounds {
                out.push((i, None));
            }
            out.extend((0..n).map(|q| (i, Some(q))));
        }
        out
    }
}

/// One point of the final check, as the native verifier computes it.
#[derive(Clone, Debug)]
pub struct FinalPoint {
    pub round: usize,
    pub query: Option<usize>,
    pub z: Ef10,
    pub weight: Ef10,
    /// `eq(alpha[j..t], z^(2^l))`.
    pub eq: Ef10,
    /// `z^(2^L)`.
    pub zmax: Ef10,
    /// `p(zmax)`.
    pub h: Ef10,
}

/// Every intermediate value of the native final check.
#[derive(Clone, Debug)]
pub struct FinalWitness {
    pub alphas: Vec<Ef10>,
    pub u_cube: Vec<Ef10>,
    pub final_poly: Vec<Ef10>,
    pub points: Vec<FinalPoint>,
    pub prefix: Ef10,
    pub suffix: Ef10,
    /// The right-hand side; the native verifier accepts iff it equals the last claim.
    pub acc: Ef10,
}

/// Replays the native final check. `transcript` is the whole transcript log.
pub fn final_witness(fl: &FinalLayout, witness: &WhirWitness, final_poly: &[Ef10], transcript: &[BabyBear]) -> FinalWitness {
    let ext = |at: usize| ef10::from_coeffs(&core::array::from_fn(|k| transcript[at + k]));
    let alphas: Vec<Ef10> = fl.t_alpha.iter().map(|&at| ext(at)).collect();
    let u0 = ext(fl.t_u[0]);
    let mut u_cube: Vec<Ef10> = Vec::with_capacity(fl.t + fl.f);
    let mut pw = u0;
    for _ in 0..fl.l_skip {
        u_cube.push(pw);
        pw = pw * pw;
    }
    u_cube.extend(fl.t_u[1..].iter().map(|&at| ext(at)));
    assert_eq!(u_cube.len(), fl.t + fl.f);
    assert_eq!(final_poly.len(), 1 << fl.f);
    let prefix = eval_mobius_eq_mle(&u_cube[..fl.t], &alphas);
    let suffix = eval_mle_evals_at_point(&mut final_poly.to_vec(), &u_cube[fl.t..]);
    let mut acc = prefix * suffix;
    let mut points = Vec::with_capacity(fl.num_points());
    for (round, query) in fl.points() {
        let w = &witness.rounds[round];
        let j = fl.k * (round + 1);
        let (z, weight) = match query {
            None => (w.z0_y0.expect("out-of-domain point").0, w.gamma),
            Some(q) => (Ef10::from(w.queries[q].zi), w.gamma.exp_u64(q as u64 + 2)),
        };
        let mut pows = Vec::with_capacity(fl.t - j + 1);
        let mut p = z;
        for _ in 0..=fl.t - j {
            pows.push(p);
            p = p * p;
        }
        let (zmax, left) = pows.split_last().unwrap();
        let eq: Ef10 = eval_eq_mle(&alphas[j..], left);
        let h: Ef10 = horner_eval::<Ef10, Ef10, Ef10>(final_poly, *zmax);
        acc += weight * eq * h;
        points.push(FinalPoint { round, query, z, weight, eq, zmax: *zmax, h });
    }
    FinalWitness { alphas, u_cube, final_poly: final_poly.to_vec(), points, prefix, suffix, acc }
}

fn put(row: &mut [BabyBear], at: usize, x: Ef10) {
    row[at..at + D].copy_from_slice(&coeffs(x));
}

// ---------------------------------------------------------------------------------------------
// The coefficient table.
// ---------------------------------------------------------------------------------------------

/// The final polynomial's coefficients: one row per coefficient, looked up from the transcript
/// and offered as `(index, coefficient[10])` on the table bus (`lookups` times each).
pub struct FinalCoeffAir {
    transcript_bus: BusIndex,
    table_bus: BusIndex,
    prep: RowMajorMatrix<BabyBear>,
}

impl FinalCoeffAir {
    /// `lookups`: uses of every coefficient (one per point, one for the multilinear evaluation).
    pub fn new(transcript_bus: BusIndex, table_bus: BusIndex, fl: &FinalLayout, lookups: usize) -> Self {
        let rows = 1usize << fl.f;
        let mut prep = vec![BabyBear::ZERO; rows * 3];
        for c in 0..rows {
            prep[c * 3] = BabyBear::from_usize(c);
            prep[c * 3 + 1] = BabyBear::from_usize(fl.t_final_poly + c * D);
            prep[c * 3 + 2] = BabyBear::from_usize(lookups);
        }
        Self { transcript_bus, table_bus, prep: RowMajorMatrix::new(prep, 3) }
    }
}

impl BaseAirWithPublicValues<BabyBear> for FinalCoeffAir {}
impl PartitionedBaseAir<BabyBear> for FinalCoeffAir {}
impl BaseAir<BabyBear> for FinalCoeffAir {
    fn width(&self) -> usize {
        D
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for FinalCoeffAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let pl = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let lr = main.row_slice(0).unwrap();
        let coeff: Ext<AB::Expr> = ef10::read(&lr, 0);
        for k in 0..D {
            builder.push_interaction(self.transcript_bus, [p[1].clone() + AB::Expr::from_usize(k), coeff[k].clone()], AB::Expr::ONE, 1);
        }
        let mut key = vec![p[0].clone()];
        key.extend(coeff.iter().cloned());
        builder.push_interaction(self.table_bus, key, -p[2].clone(), 0);
    }
}

/// Main trace of [`FinalCoeffAir`].
pub fn final_coeff_trace(final_poly: &[Ef10]) -> RowMajorMatrix<BabyBear> {
    RowMajorMatrix::new(final_poly.iter().flat_map(|c| coeffs(*c)).collect(), D)
}

// ---------------------------------------------------------------------------------------------
// Horner evaluation.
// ---------------------------------------------------------------------------------------------

/// Coefficients per row of [`FinalHornerAir`]: the Horner step of a row has degree
/// `HORNER_STEPS + 1` in the witness and is gated by one preprocessed selector.
pub const HORNER_STEPS: usize = crate::MAX_CONSTRAINT_DEGREE - 2;

pub const HO_ACC: usize = 0;
pub const HO_X: usize = D;
/// The coefficients of the row, 10 columns each.
pub const HO_COEFF: usize = 2 * D;
/// Main width of [`FinalHornerAir`].
pub const HORNER_WIDTH: usize = (2 + HORNER_STEPS) * D;

const PH_START: usize = 0;
/// The row holds coefficients and the next row continues the point.
const PH_STEP: usize = 1;
/// The row after the last coefficients of a point: `acc = p(x)`.
const PH_END: usize = 2;
const PH_POINT: usize = 3;
/// Per coefficient of the row: it is a coefficient (the leading ones of a point's first row may
/// be padding) and its index.
const PH_ACTIVE: usize = 4;
const PH_C: usize = PH_ACTIVE + HORNER_STEPS;
const HORNER_PREP_WIDTH: usize = PH_C + HORNER_STEPS;

/// Rows of one point in [`FinalHornerAir`].
fn horner_rows(n: usize) -> usize {
    n.div_ceil(HORNER_STEPS) + 1
}

/// The coefficient indices of a point in row order: `None` for the leading padding, then
/// `n - 1 .. 0`.
fn horner_slots(n: usize) -> Vec<Option<usize>> {
    let mut slots = vec![None; n.next_multiple_of(HORNER_STEPS) - n];
    slots.extend((0..n).rev().map(Some));
    slots
}

/// `p(x)` for every point: the coefficients `c = 2^f - 1 .. 0`, [`HORNER_STEPS`] per row with
/// `acc' = (..(acc x + coeff_0) x ..) x + coeff_last` from `acc = 0` (padding in front of the
/// highest coefficient is zero), then a row with `acc = p(x)`.
///
/// Buses: table bus (looks up `(c, coeff)`); eval bus (sends `(point, x[10], p(x)[10])` on the
/// last row of a point to [`FinalPointAir`]).
pub struct FinalHornerAir {
    table_bus: BusIndex,
    eval_bus: BusIndex,
    prep: RowMajorMatrix<BabyBear>,
}

impl FinalHornerAir {
    pub fn new(table_bus: BusIndex, eval_bus: BusIndex, fl: &FinalLayout) -> Self {
        Self::for_points(table_bus, eval_bus, fl, &(0..fl.num_points()).collect::<Vec<_>>())
    }

    /// The AIR for the points `ids` only (the others are evaluated by [`LaneHornerAir`]).
    pub fn for_points(table_bus: BusIndex, eval_bus: BusIndex, fl: &FinalLayout, ids: &[usize]) -> Self {
        let n = 1usize << fl.f;
        let per_point = horner_rows(n);
        let rows = (ids.len() * per_point).max(1).next_power_of_two();
        let slots = horner_slots(n);
        let w = HORNER_PREP_WIDTH;
        let mut prep = vec![BabyBear::ZERO; rows * w];
        for (point, &id) in ids.iter().enumerate() {
            for i in 0..per_point {
                let p = &mut prep[(point * per_point + i) * w..(point * per_point + i + 1) * w];
                p[PH_START] = BabyBear::from_bool(i == 0);
                p[PH_POINT] = BabyBear::from_usize(id);
                if i == per_point - 1 {
                    p[PH_END] = BabyBear::ONE;
                    continue;
                }
                p[PH_STEP] = BabyBear::ONE;
                for (s, slot) in slots[i * HORNER_STEPS..(i + 1) * HORNER_STEPS].iter().enumerate() {
                    if let Some(c) = *slot {
                        p[PH_ACTIVE + s] = BabyBear::ONE;
                        p[PH_C + s] = BabyBear::from_usize(c);
                    }
                }
            }
        }
        Self { table_bus, eval_bus, prep: RowMajorMatrix::new(prep, w) }
    }

    /// Rows of one point.
    pub fn rows_per_point(fl: &FinalLayout) -> usize {
        horner_rows(1 << fl.f)
    }

    /// The points `points` in an AIR of their own (see [`crate::split_point`]): a point is a
    /// block of [`Self::rows_per_point`] rows that starts with `acc = 0` and ends with its
    /// message on the eval bus. Its main trace is [`crate::rows_part`] of the same rows.
    pub fn part(mut self, fl: &FinalLayout, points: core::ops::Range<usize>) -> Self {
        let n = Self::rows_per_point(fl);
        self.prep = crate::rows_part(&self.prep, points.start * n..points.end * n);
        self
    }
}

impl BaseAirWithPublicValues<BabyBear> for FinalHornerAir {}
impl PartitionedBaseAir<BabyBear> for FinalHornerAir {}
impl BaseAir<BabyBear> for FinalHornerAir {
    fn width(&self) -> usize {
        HORNER_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for FinalHornerAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let pl = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let step = p[PH_STEP].clone();
        let main = builder.main();
        let (lr, nr) = (main.row_slice(0).unwrap(), main.row_slice(1).unwrap());
        let acc: Ext<AB::Expr> = ef10::read(&lr, HO_ACC);
        let x: Ext<AB::Expr> = ef10::read(&lr, HO_X);

        ef10::assert_eq_when(builder, &p[PH_START], &acc, &ef10::from_base(AB::Expr::ZERO));
        // The Horner steps of the row; a slot that holds no coefficient is zero. A step row is
        // never the last row of the trace (the row after it ends its point).
        let mut stepped = acc.clone();
        for s in 0..HORNER_STEPS {
            let coeff: Ext<AB::Expr> = ef10::read(&lr, HO_COEFF + s * D);
            for k in 0..D {
                builder.assert_zero((step.clone() - p[PH_ACTIVE + s].clone()) * coeff[k].clone());
            }
            stepped = ef10::add(&ef10::mul(&stepped, &x), &coeff);
            let mut key = vec![p[PH_C + s].clone()];
            key.extend(coeff.iter().cloned());
            builder.push_interaction(self.table_bus, key, p[PH_ACTIVE + s].clone(), 1);
        }
        ef10::assert_eq_when(builder, &step, &ef10::read(&nr, HO_X), &x);
        ef10::assert_eq_when(builder, &step, &ef10::read(&nr, HO_ACC), &stepped);

        let mut eval = vec![p[PH_POINT].clone()];
        eval.extend(x.iter().cloned());
        eval.extend(acc.iter().cloned());
        builder.push_interaction(self.eval_bus, eval, p[PH_END].clone(), 1);
    }
}

/// Main trace of [`FinalHornerAir`] and `p(x)` per point.
pub fn final_horner_trace(fl: &FinalLayout, w: &FinalWitness) -> (RowMajorMatrix<BabyBear>, Vec<Ef10>) {
    final_horner_trace_for(fl, w, &(0..w.points.len()).collect::<Vec<_>>())
}

/// As [`final_horner_trace`], for the points `ids`.
pub fn final_horner_trace_for(fl: &FinalLayout, w: &FinalWitness, ids: &[usize]) -> (RowMajorMatrix<BabyBear>, Vec<Ef10>) {
    let n = 1usize << fl.f;
    let per_point = horner_rows(n);
    let rows = (ids.len() * per_point).max(1).next_power_of_two();
    let slots = horner_slots(n);
    let mut values = vec![BabyBear::ZERO; rows * HORNER_WIDTH];
    let mut out = Vec::with_capacity(ids.len());
    for (point, pt) in ids.iter().map(|&id| &w.points[id]).enumerate() {
        let mut acc = Ef10::ZERO;
        for i in 0..per_point {
            let row = &mut values[(point * per_point + i) * HORNER_WIDTH..(point * per_point + i + 1) * HORNER_WIDTH];
            put(row, HO_ACC, acc);
            put(row, HO_X, pt.zmax);
            if i == per_point - 1 {
                break;
            }
            for (s, slot) in slots[i * HORNER_STEPS..(i + 1) * HORNER_STEPS].iter().enumerate() {
                let coeff = slot.map_or(Ef10::ZERO, |c| w.final_poly[c]);
                put(row, HO_COEFF + s * D, coeff);
                acc = acc * pt.zmax + coeff;
            }
        }
        out.push(acc);
    }
    (RowMajorMatrix::new(values, HORNER_WIDTH), out)
}

// ---------------------------------------------------------------------------------------------
// Horner evaluation, many base-field points per row.
// ---------------------------------------------------------------------------------------------

/// The ids of the points whose evaluation point `z^(2^L)` is a base-field element: the query
/// points (the out-of-domain points are extension elements).
pub fn base_points(fl: &FinalLayout) -> Vec<usize> {
    fl.points().iter().enumerate().filter(|(_, (_, q))| q.is_some()).map(|(id, _)| id).collect()
}

/// Main width of [`LaneHornerAir`] with `lanes` lanes.
pub fn lane_width(lanes: usize) -> usize {
    HORNER_STEPS * D + lanes * (D + 1)
}

/// Lanes of [`LaneHornerAir`] for `points` points: the count with the fewest padded cells, each
/// column counted as `2^10` cells more (about what a column costs the verifier of the proof).
pub fn lane_count(fl: &FinalLayout, points: usize) -> usize {
    let per_point = horner_rows(1 << fl.f);
    let cost = |lanes: usize| (points.div_ceil(lanes) * per_point).next_power_of_two() * lane_width(lanes) + (lane_width(lanes) << 10);
    (1..=points.clamp(1, 128)).min_by_key(|&l| cost(l)).unwrap()
}

const PL_START: usize = 0;
const PL_STEP: usize = 1;
const PL_ACTIVE: usize = 2;
const PL_C: usize = PL_ACTIVE + HORNER_STEPS;
/// Per lane: the point id and the multiplicity of its message (one on the last row of a block).
const PL_LANES: usize = PL_C + HORNER_STEPS;

/// `p(x)` for base-field points `x`, `lanes` points side by side. A block of rows walks the
/// coefficients once for all its lanes, [`HORNER_STEPS`] per row from `acc = 0`, with
/// `acc' = acc x^S + c_0 x^(S-1) + .. + c_(S-1)` per lane. A lane holds `acc` and `x` (11
/// columns); the coefficients of a row are shared by the lanes and looked up once per block. The
/// row after the last coefficients holds `acc = p(x)` and sends `(point, x, 0.., p(x)[10])` per
/// lane, the message [`FinalPointAir`] receives for a query point.
///
/// The step constraint has degree `HORNER_STEPS + 2`.
pub struct LaneHornerAir {
    table_bus: BusIndex,
    eval_bus: BusIndex,
    lanes: usize,
    prep: RowMajorMatrix<BabyBear>,
}

impl LaneHornerAir {
    pub fn new(table_bus: BusIndex, eval_bus: BusIndex, fl: &FinalLayout, ids: &[usize], lanes: usize) -> Self {
        let n = 1usize << fl.f;
        let per_point = horner_rows(n);
        let blocks = ids.len().div_ceil(lanes);
        let rows = (blocks * per_point).max(1).next_power_of_two();
        let slots = horner_slots(n);
        let w = PL_LANES + 2 * lanes;
        let mut prep = vec![BabyBear::ZERO; rows * w];
        for b in 0..blocks {
            for i in 0..per_point {
                let p = &mut prep[(b * per_point + i) * w..(b * per_point + i + 1) * w];
                p[PL_START] = BabyBear::from_bool(i == 0);
                if i == per_point - 1 {
                    for (l, &id) in ids[b * lanes..].iter().take(lanes).enumerate() {
                        p[PL_LANES + 2 * l] = BabyBear::from_usize(id);
                        p[PL_LANES + 2 * l + 1] = BabyBear::ONE;
                    }
                    continue;
                }
                p[PL_STEP] = BabyBear::ONE;
                for (s, slot) in slots[i * HORNER_STEPS..(i + 1) * HORNER_STEPS].iter().enumerate() {
                    if let Some(c) = *slot {
                        p[PL_ACTIVE + s] = BabyBear::ONE;
                        p[PL_C + s] = BabyBear::from_usize(c);
                    }
                }
            }
        }
        Self { table_bus, eval_bus, lanes, prep: RowMajorMatrix::new(prep, w) }
    }

    /// Coefficient walks for `points` points: every coefficient is looked up this often.
    pub fn blocks(points: usize, lanes: usize) -> usize {
        points.div_ceil(lanes)
    }
}

impl BaseAirWithPublicValues<BabyBear> for LaneHornerAir {}
impl PartitionedBaseAir<BabyBear> for LaneHornerAir {}
impl BaseAir<BabyBear> for LaneHornerAir {
    fn width(&self) -> usize {
        lane_width(self.lanes)
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for LaneHornerAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let pl = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let (start, step) = (p[PL_START].clone(), p[PL_STEP].clone());
        let main = builder.main();
        let (lr, nr) = (main.row_slice(0).unwrap(), main.row_slice(1).unwrap());
        let coeffs: Vec<Ext<AB::Expr>> = (0..HORNER_STEPS).map(|s| ef10::read(&lr, s * D)).collect();
        for (s, c) in coeffs.iter().enumerate() {
            for k in 0..D {
                builder.assert_zero((step.clone() - p[PL_ACTIVE + s].clone()) * c[k].clone());
            }
            let mut key = vec![p[PL_C + s].clone()];
            key.extend(c.iter().cloned());
            builder.push_interaction(self.table_bus, key, p[PL_ACTIVE + s].clone(), 1);
        }
        for l in 0..self.lanes {
            let at = HORNER_STEPS * D + l * (D + 1);
            let acc: Ext<AB::Expr> = ef10::read(&lr, at);
            let next_acc: Ext<AB::Expr> = ef10::read(&nr, at);
            let x: AB::Expr = lr[at + D].into();
            let next_x: AB::Expr = nr[at + D].into();
            let mut pows = vec![AB::Expr::ONE];
            for s in 0..HORNER_STEPS {
                pows.push(pows[s].clone() * x.clone());
            }
            for k in 0..D {
                builder.assert_zero(start.clone() * acc[k].clone());
                let mut stepped = acc[k].clone() * pows[HORNER_STEPS].clone();
                for (s, c) in coeffs.iter().enumerate() {
                    stepped += c[k].clone() * pows[HORNER_STEPS - 1 - s].clone();
                }
                builder.assert_zero(step.clone() * (next_acc[k].clone() - stepped));
            }
            builder.assert_zero(step.clone() * (next_x - x.clone()));
            let mut eval = vec![p[PL_LANES + 2 * l].clone(), x];
            eval.extend((1..D).map(|_| AB::Expr::ZERO));
            eval.extend(acc.iter().cloned());
            builder.push_interaction(self.eval_bus, eval, p[PL_LANES + 2 * l + 1].clone(), 1);
        }
    }
}

/// Main trace of [`LaneHornerAir`] for the base-field points `ids`.
pub fn lane_horner_trace(fl: &FinalLayout, w: &FinalWitness, ids: &[usize], lanes: usize) -> RowMajorMatrix<BabyBear> {
    let n = 1usize << fl.f;
    let per_point = horner_rows(n);
    let blocks = ids.len().div_ceil(lanes);
    let rows = (blocks * per_point).max(1).next_power_of_two();
    let slots = horner_slots(n);
    let width = lane_width(lanes);
    let mut values = vec![BabyBear::ZERO; rows * width];
    for b in 0..blocks {
        // a lane without a point walks x = 0, so the step constraint holds there too
        let mut xs: Vec<BabyBear> = ids[b * lanes..].iter().take(lanes).map(|&id| coeffs(w.points[id].zmax)[0]).collect();
        xs.resize(lanes, BabyBear::ZERO);
        let mut accs = vec![Ef10::ZERO; lanes];
        for i in 0..per_point {
            let row = &mut values[(b * per_point + i) * width..(b * per_point + i + 1) * width];
            for (l, (acc, x)) in accs.iter().zip(&xs).enumerate() {
                let at = HORNER_STEPS * D + l * (D + 1);
                put(row, at, *acc);
                row[at + D] = *x;
            }
            if i == per_point - 1 {
                break;
            }
            for (s, slot) in slots[i * HORNER_STEPS..(i + 1) * HORNER_STEPS].iter().enumerate() {
                let c = slot.map_or(Ef10::ZERO, |c| w.final_poly[c]);
                put(row, s * D, c);
                for (acc, x) in accs.iter_mut().zip(&xs) {
                    *acc = *acc * Ef10::from(*x) + c;
                }
            }
        }
    }
    RowMajorMatrix::new(values, width)
}

// ---------------------------------------------------------------------------------------------
// The points.
// ---------------------------------------------------------------------------------------------

/// Column layout of [`FinalPointAir`] for `lmax` slots.
#[derive(Clone, Copy, Debug)]
pub struct PointCols {
    pub lmax: usize,
}

impl PointCols {
    pub fn z(&self) -> usize {
        0
    }
    /// Power slot `m <= lmax`.
    pub fn pw(&self, m: usize) -> usize {
        (1 + m) * D
    }
    /// `alpha_{k+m} pw_m`, `m < lmax`.
    pub fn g(&self, m: usize) -> usize {
        (2 + self.lmax + m) * D
    }
    /// The `eq` product before slot `m`, `m <= lmax`.
    pub fn e(&self, m: usize) -> usize {
        (2 + 2 * self.lmax + m) * D
    }
    /// `alpha_{k+m}`, `m < lmax`.
    pub fn alpha(&self, m: usize) -> usize {
        (3 + 3 * self.lmax + m) * D
    }
    fn tail(&self, i: usize) -> usize {
        (3 + 4 * self.lmax + i) * D
    }
    /// `p(pw_lmax)`; on the tail row the `mobius_eq p_mle` term.
    pub fn h(&self) -> usize {
        self.tail(0)
    }
    pub fn weight(&self) -> usize {
        self.tail(1)
    }
    /// `weight * eq`.
    pub fn wt(&self) -> usize {
        self.tail(2)
    }
    /// `wt * h`.
    pub fn term(&self) -> usize {
        self.tail(3)
    }
    /// The running sum of the terms before this row.
    pub fn sum(&self) -> usize {
        self.tail(4)
    }
    pub fn width(&self) -> usize {
        self.tail(5)
    }
}

const PP_FIRST: usize = 0;
const PP_POINT: usize = 1;
const PP_QUERY: usize = 2;
const PP_OOD: usize = 3;
const PP_TAIL: usize = 4;
const PP_ROUND: usize = 5;
const PP_Q: usize = 6;
const PP_ID: usize = 7;
const PP_T_Z: usize = 8;
const PP_T_W: usize = 9;
/// `use[lmax]`, then `start[lmax + 1]`.
const PP_USE: usize = 10;

/// One row per point and a tail row: the powers `z^(2^l)`, the `eq` product with the later
/// `alpha`s, the weighted term `w eq p(z^(2^L))` and the running sum; the tail row states
/// `claim == sum + mobius_eq p_mle`.
///
/// Buses:
/// * transcript bus: `alpha_k .. alpha_{t-1}` on the first row (then carried), the
///   out-of-domain point and its weight `gamma`;
/// * final bus: receives `(round, query, zi, gamma^(q+2)[10])` from the batching AIR;
/// * eval bus: receives `(point, pw_lmax[10], p(pw_lmax)[10])` from [`FinalHornerAir`];
/// * term bus: receives `(mobius_eq p_mle)[10]` from [`FinalMleAir`] on the tail row;
/// * claim bus: receives `(rounds, 0, claim[10])`, the claim after the last round.
pub struct FinalPointAir {
    transcript_bus: BusIndex,
    final_bus: BusIndex,
    eval_bus: BusIndex,
    term_bus: BusIndex,
    claim_bus: BusIndex,
    lmax: usize,
    rounds: usize,
    t_alpha: Vec<usize>,
    prep: RowMajorMatrix<BabyBear>,
}

impl FinalPointAir {
    pub fn new(
        transcript_bus: BusIndex,
        final_bus: BusIndex,
        eval_bus: BusIndex,
        term_bus: BusIndex,
        claim_bus: BusIndex,
        fl: &FinalLayout,
    ) -> Self {
        let lmax = fl.lmax;
        let width = PP_USE + 2 * lmax + 1;
        let points = fl.points();
        let rows = (points.len() + 1).next_power_of_two();
        let mut prep = vec![BabyBear::ZERO; rows * width];
        for (id, &(round, query)) in points.iter().enumerate() {
            let p = &mut prep[id * width..(id + 1) * width];
            p[PP_FIRST] = BabyBear::from_bool(id == 0);
            p[PP_POINT] = BabyBear::ONE;
            p[PP_ROUND] = BabyBear::from_usize(round);
            p[PP_ID] = BabyBear::from_usize(id);
            match query {
                Some(q) => {
                    p[PP_QUERY] = BabyBear::ONE;
                    p[PP_Q] = BabyBear::from_usize(q);
                }
                None => {
                    p[PP_OOD] = BabyBear::ONE;
                    p[PP_T_Z] = BabyBear::from_usize(fl.t_z0[round]);
                    p[PP_T_W] = BabyBear::from_usize(fl.t_gamma[round]);
                }
            }
            let start = fl.k * round;
            for m in start..lmax {
                p[PP_USE + m] = BabyBear::ONE;
            }
            p[PP_USE + lmax + start] = BabyBear::ONE;
        }
        prep[points.len() * width + PP_TAIL] = BabyBear::ONE;
        Self {
            transcript_bus,
            final_bus,
            eval_bus,
            term_bus,
            claim_bus,
            lmax,
            rounds: fl.rounds,
            t_alpha: fl.t_alpha[fl.k..].to_vec(),
            prep: RowMajorMatrix::new(prep, width),
        }
    }

    pub fn cols(&self) -> PointCols {
        PointCols { lmax: self.lmax }
    }
}

impl BaseAirWithPublicValues<BabyBear> for FinalPointAir {}
impl PartitionedBaseAir<BabyBear> for FinalPointAir {}
impl BaseAir<BabyBear> for FinalPointAir {
    fn width(&self) -> usize {
        self.cols().width()
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for FinalPointAir {
    fn eval(&self, builder: &mut AB) {
        let (lmax, c) = (self.lmax, self.cols());
        let prep = builder.preprocessed();
        let pl = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let (lr, nr) = (main.row_slice(0).unwrap(), main.row_slice(1).unwrap());
        let local: &[AB::Var] = &lr;
        let next: &[AB::Var] = &nr;
        let at = |col: usize| -> Ext<AB::Expr> { ef10::read(local, col) };
        let z = at(c.z());
        let (first, point, query, ood, tail) =
            (p[PP_FIRST].clone(), p[PP_POINT].clone(), p[PP_QUERY].clone(), p[PP_OOD].clone(), p[PP_TAIL].clone());

        // A query point is a base-field element.
        for k in 1..D {
            builder.assert_zero(query.clone() * z[k].clone());
        }
        for m in 0..=lmax {
            let start = p[PP_USE + lmax + m].clone();
            ef10::assert_eq_when(builder, &start, &at(c.pw(m)), &z);
            ef10::assert_eq_when(builder, &start, &at(c.e(m)), &ef10::one());
        }
        for m in 0..lmax {
            let used = p[PP_USE + m].clone();
            let (pw, alpha, g) = (at(c.pw(m)), at(c.alpha(m)), at(c.g(m)));
            ef10::assert_eq(builder, &g, &ef10::mul(&alpha, &pw));
            ef10::assert_eq_when(builder, &used, &at(c.pw(m + 1)), &ef10::mul(&pw, &pw));
            // eq factor: 1 - alpha - pw + 2 alpha pw.
            let factor = ef10::add(&ef10::sub(&ef10::sub(&ef10::one(), &alpha), &pw), &ef10::scale(&g, &AB::Expr::TWO));
            ef10::assert_eq_when(builder, &used, &at(c.e(m + 1)), &ef10::mul(&at(c.e(m)), &factor));
            // The alphas are the same on every row; the first row binds them.
            let next_alpha: Ext<AB::Expr> = ef10::read(next, c.alpha(m));
            for k in 0..D {
                builder.when_transition().assert_zero(next_alpha[k].clone() - alpha[k].clone());
                let t = AB::Expr::from_usize(self.t_alpha[m] + k);
                builder.push_interaction(self.transcript_bus, [t, alpha[k].clone()], first.clone(), 1);
            }
        }
        let (h, weight, wt, term, sum) = (at(c.h()), at(c.weight()), at(c.wt()), at(c.term()), at(c.sum()));
        ef10::assert_eq(builder, &wt, &ef10::mul(&weight, &at(c.e(lmax))));
        ef10::assert_eq(builder, &term, &ef10::mul(&wt, &h));
        ef10::assert_eq_when(builder, &first, &sum, &ef10::from_base(AB::Expr::ZERO));
        // The tail follows the last point, so no transition selector is needed.
        ef10::assert_eq_when(builder, &point, &ef10::read(next, c.sum()), &ef10::add(&sum, &term));

        for k in 0..D {
            let i = AB::Expr::from_usize(k);
            builder.push_interaction(self.transcript_bus, [p[PP_T_Z].clone() + i.clone(), z[k].clone()], ood.clone(), 1);
            builder.push_interaction(self.transcript_bus, [p[PP_T_W].clone() + i, weight[k].clone()], ood.clone(), 1);
        }
        let mut from_batch = vec![p[PP_ROUND].clone(), p[PP_Q].clone(), z[0].clone()];
        from_batch.extend(weight.iter().cloned());
        builder.push_interaction(self.final_bus, from_batch, -query, 1);
        let mut eval = vec![p[PP_ID].clone()];
        eval.extend(at(c.pw(lmax)));
        eval.extend(h.iter().cloned());
        builder.push_interaction(self.eval_bus, eval, -point, 1);
        builder.push_interaction(self.term_bus, h.to_vec(), -tail.clone(), 1);
        let mut claim = vec![AB::Expr::from_usize(self.rounds), AB::Expr::ZERO];
        claim.extend(ef10::add(&sum, &h));
        builder.push_interaction(self.claim_bus, claim, -tail, 1);
    }
}

/// Main trace of [`FinalPointAir`] and the sum of the point terms.
pub fn final_point_trace(fl: &FinalLayout, w: &FinalWitness) -> (RowMajorMatrix<BabyBear>, Ef10) {
    let c = PointCols { lmax: fl.lmax };
    let width = c.width();
    let rows = (w.points.len() + 1).next_power_of_two();
    let mut values = vec![BabyBear::ZERO; rows * width];
    let alphas = &w.alphas[fl.k..];
    for r in 0..rows {
        for (m, a) in alphas.iter().enumerate() {
            put(&mut values[r * width..(r + 1) * width], c.alpha(m), *a);
        }
    }
    let mut sum = Ef10::ZERO;
    for (id, pt) in w.points.iter().enumerate() {
        let row = &mut values[id * width..(id + 1) * width];
        put(row, c.z(), pt.z);
        let start = fl.k * pt.round;
        let (mut pw, mut e) = (pt.z, Ef10::ONE);
        for m in 0..=fl.lmax {
            if m >= start {
                put(row, c.pw(m), pw);
                put(row, c.e(m), e);
            }
            if m < fl.lmax {
                // Unused slots hold zero powers, so their products are zero.
                let slot_pw = if m >= start { pw } else { Ef10::ZERO };
                put(row, c.g(m), alphas[m] * slot_pw);
                if m >= start {
                    e *= Ef10::ONE - alphas[m] - pw + (alphas[m] * pw).double();
                    pw = pw * pw;
                }
            }
        }
        assert_eq!(pw, pt.zmax);
        assert_eq!(e, pt.eq);
        let wt = pt.weight * e;
        put(row, c.h(), pt.h);
        put(row, c.weight(), pt.weight);
        put(row, c.wt(), wt);
        put(row, c.term(), wt * pt.h);
        put(row, c.sum(), sum);
        sum += wt * pt.h;
    }
    let tail = &mut values[w.points.len() * width..(w.points.len() + 1) * width];
    put(tail, c.h(), w.prefix * w.suffix);
    put(tail, c.sum(), sum);
    (RowMajorMatrix::new(values, width), sum)
}

// ---------------------------------------------------------------------------------------------
// mobius_eq(u[..t], alpha) * p_mle(u[t..]).
// ---------------------------------------------------------------------------------------------

pub const ML_W: usize = 0;
pub const ML_X: usize = D;
/// `x coeff` on prefix rows, `w x` on tree rows, `w coeff` on leaf rows.
pub const ML_PROD: usize = 2 * D;
/// `alpha_i` on prefix rows, the coefficient on leaf rows.
pub const ML_COEFF: usize = 3 * D;
pub const ML_SUM: usize = 4 * D;
/// Main width of [`FinalMleAir`].
pub const MLE_WIDTH: usize = 5 * D;

const PM_FIRST: usize = 0;
const PM_PREFIX: usize = 1;
/// The next row's `x` is this row's square (`u_0^(2^i)`).
const PM_SQUARE: usize = 2;
/// `x` is looked up from the transcript.
const PM_LOOK_X: usize = 3;
const PM_T_X: usize = 4;
const PM_T_ALPHA: usize = 5;
const PM_INTERNAL: usize = 6;
/// A tree node other than the root: its weight comes from its parent.
const PM_RECEIVE: usize = 7;
const PM_LEAF: usize = 8;
const PM_NODE: usize = 9;
const PM_C: usize = 10;
const PM_TAIL: usize = 11;
/// Preprocessed width of [`FinalMleAir`].
pub const MLE_PREP_WIDTH: usize = 12;

/// `mobius_eq(u[..t], alpha) p_mle(u[t..])`.
///
/// * `t` prefix rows: `w' = w ((1 - 2 u_i)(1 - alpha_i) + u_i alpha_i)`, from `w = 1`.
/// * The binary tree over the `f` remaining variables in heap order (node `n`, children `2n`,
///   `2n + 1`): the root continues from the prefix product; a node of depth `d` with weight `w`
///   gives `w (1 - x)` and `w x` to its children, `x = u[t + f - 1 - d]`. Weights travel over the
///   tree bus as `(node, w[10])`.
/// * Leaves `n = 2^f + c` add `w coeff_c` to the running sum; the tail row sends the total on the
///   term bus.
///
/// Buses: transcript bus (`u`, `alpha`), table bus (coefficients), tree bus (internal), term bus.
pub struct FinalMleAir {
    transcript_bus: BusIndex,
    table_bus: BusIndex,
    tree_bus: BusIndex,
    term_bus: BusIndex,
    prep: RowMajorMatrix<BabyBear>,
}

/// Rows of [`FinalMleAir`]: prefix rows, the tree and the tail.
pub fn final_mle_rows(fl: &FinalLayout) -> usize {
    fl.t + (2usize << fl.f)
}

impl FinalMleAir {
    pub fn new(transcript_bus: BusIndex, table_bus: BusIndex, tree_bus: BusIndex, term_bus: BusIndex, fl: &FinalLayout) -> Self {
        let rows = final_mle_rows(fl).next_power_of_two();
        let mut prep = vec![BabyBear::ZERO; rows * MLE_PREP_WIDTH];
        let row = |r: usize| r * MLE_PREP_WIDTH;
        for i in 0..fl.t {
            let at = row(i);
            let p = &mut prep[at..at + MLE_PREP_WIDTH];
            p[PM_FIRST] = BabyBear::from_bool(i == 0);
            p[PM_PREFIX] = BabyBear::ONE;
            p[PM_SQUARE] = BabyBear::from_bool(i + 1 < fl.l_skip);
            if i == 0 || i >= fl.l_skip {
                p[PM_LOOK_X] = BabyBear::ONE;
                p[PM_T_X] = BabyBear::from_usize(fl.t_u_cube(i));
            }
            p[PM_T_ALPHA] = BabyBear::from_usize(fl.t_alpha[i]);
        }
        for n in 1..2usize << fl.f {
            let at = row(fl.t + n - 1);
            let p = &mut prep[at..at + MLE_PREP_WIDTH];
            p[PM_NODE] = BabyBear::from_usize(n);
            p[PM_RECEIVE] = BabyBear::from_bool(n > 1);
            if n < 1 << fl.f {
                let depth = n.ilog2() as usize;
                p[PM_INTERNAL] = BabyBear::ONE;
                p[PM_LOOK_X] = BabyBear::ONE;
                p[PM_T_X] = BabyBear::from_usize(fl.t_u_cube(fl.t + fl.f - 1 - depth));
            } else {
                p[PM_LEAF] = BabyBear::ONE;
                p[PM_C] = BabyBear::from_usize(n - (1 << fl.f));
            }
        }
        let at = row(fl.t + (2usize << fl.f) - 1);
        prep[at + PM_TAIL] = BabyBear::ONE;
        Self { transcript_bus, table_bus, tree_bus, term_bus, prep: RowMajorMatrix::new(prep, MLE_PREP_WIDTH) }
    }
}

impl BaseAirWithPublicValues<BabyBear> for FinalMleAir {}
impl PartitionedBaseAir<BabyBear> for FinalMleAir {}
impl BaseAir<BabyBear> for FinalMleAir {
    fn width(&self) -> usize {
        MLE_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for FinalMleAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let pl = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let (lr, nr) = (main.row_slice(0).unwrap(), main.row_slice(1).unwrap());
        let local: &[AB::Var] = &lr;
        let next: &[AB::Var] = &nr;
        let w: Ext<AB::Expr> = ef10::read(local, ML_W);
        let x: Ext<AB::Expr> = ef10::read(local, ML_X);
        let prod: Ext<AB::Expr> = ef10::read(local, ML_PROD);
        let coeff: Ext<AB::Expr> = ef10::read(local, ML_COEFF);
        let sum: Ext<AB::Expr> = ef10::read(local, ML_SUM);
        let next_sum: Ext<AB::Expr> = ef10::read(next, ML_SUM);
        let (prefix, internal, leaf) = (p[PM_PREFIX].clone(), p[PM_INTERNAL].clone(), p[PM_LEAF].clone());

        ef10::assert_eq_when(builder, &p[PM_FIRST], &w, &ef10::one());
        // Prefix: w' = w (1 - alpha - 2 u + 3 u alpha). The root follows the last prefix row.
        ef10::assert_eq_when(builder, &prefix, &prod, &ef10::mul(&x, &coeff));
        let factor = ef10::add(
            &ef10::sub(&ef10::sub(&ef10::one(), &coeff), &ef10::scale(&x, &AB::Expr::TWO)),
            &ef10::scale(&prod, &AB::Expr::from_u32(3)),
        );
        ef10::assert_eq_when(builder, &prefix, &ef10::read(next, ML_W), &ef10::mul(&w, &factor));
        ef10::assert_eq_when(builder, &p[PM_SQUARE], &ef10::read(next, ML_X), &ef10::mul(&x, &x));
        // Tree.
        ef10::assert_eq_when(builder, &internal, &prod, &ef10::mul(&w, &x));
        ef10::assert_eq_when(builder, &leaf, &prod, &ef10::mul(&w, &coeff));
        // The sum is zero before the first leaf and collects the leaf products.
        let before = prefix.clone() + internal.clone();
        for k in 0..D {
            builder.assert_zero(before.clone() * sum[k].clone());
            builder.assert_zero(before.clone() * next_sum[k].clone());
        }
        ef10::assert_eq_when(builder, &leaf, &next_sum, &ef10::add(&sum, &prod));

        for k in 0..D {
            let i = AB::Expr::from_usize(k);
            builder.push_interaction(self.transcript_bus, [p[PM_T_X].clone() + i.clone(), x[k].clone()], p[PM_LOOK_X].clone(), 1);
            builder.push_interaction(self.transcript_bus, [p[PM_T_ALPHA].clone() + i, coeff[k].clone()], prefix.clone(), 1);
        }
        let node = p[PM_NODE].clone();
        let mut own = vec![node.clone()];
        own.extend(w.iter().cloned());
        builder.push_interaction(self.tree_bus, own, -p[PM_RECEIVE].clone(), 1);
        let mut left = vec![node.clone().double()];
        left.extend(ef10::sub(&w, &prod));
        builder.push_interaction(self.tree_bus, left, internal.clone(), 1);
        let mut right = vec![node.double() + AB::Expr::ONE];
        right.extend(prod.iter().cloned());
        builder.push_interaction(self.tree_bus, right, internal, 1);
        let mut key = vec![p[PM_C].clone()];
        key.extend(coeff.iter().cloned());
        builder.push_interaction(self.table_bus, key, leaf, 1);
        builder.push_interaction(self.term_bus, sum.to_vec(), p[PM_TAIL].clone(), 1);
    }
}

/// Main trace of [`FinalMleAir`] and `mobius_eq(u[..t], alpha) p_mle(u[t..])`.
pub fn final_mle_trace(fl: &FinalLayout, w: &FinalWitness) -> (RowMajorMatrix<BabyBear>, Ef10) {
    let rows = final_mle_rows(fl).next_power_of_two();
    let mut values = vec![BabyBear::ZERO; rows * MLE_WIDTH];
    let mut weight = Ef10::ONE;
    for i in 0..fl.t {
        let row = &mut values[i * MLE_WIDTH..(i + 1) * MLE_WIDTH];
        let (u, alpha) = (w.u_cube[i], w.alphas[i]);
        put(row, ML_W, weight);
        put(row, ML_X, u);
        put(row, ML_PROD, u * alpha);
        put(row, ML_COEFF, alpha);
        weight *= (Ef10::ONE - u.double()) * (Ef10::ONE - alpha) + u * alpha;
    }
    assert_eq!(weight, w.prefix);
    let nodes = 2usize << fl.f;
    let mut weights = vec![Ef10::ZERO; nodes];
    weights[1] = weight;
    let mut sum = Ef10::ZERO;
    for n in 1..nodes {
        let r = fl.t + n - 1;
        let row = &mut values[r * MLE_WIDTH..(r + 1) * MLE_WIDTH];
        put(row, ML_W, weights[n]);
        if n < 1 << fl.f {
            let depth = n.ilog2() as usize;
            let x = w.u_cube[fl.t + fl.f - 1 - depth];
            let prod = weights[n] * x;
            put(row, ML_X, x);
            put(row, ML_PROD, prod);
            weights[2 * n] = weights[n] - prod;
            weights[2 * n + 1] = prod;
        } else {
            let coeff = w.final_poly[n - (1 << fl.f)];
            let prod = weights[n] * coeff;
            put(row, ML_COEFF, coeff);
            put(row, ML_PROD, prod);
            put(row, ML_SUM, sum);
            sum += prod;
        }
    }
    let tail = fl.t + nodes - 1;
    put(&mut values[tail * MLE_WIDTH..(tail + 1) * MLE_WIDTH], ML_SUM, sum);
    (RowMajorMatrix::new(values, MLE_WIDTH), sum)
}
