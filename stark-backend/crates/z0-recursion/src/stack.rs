//! The stacked reduction (M5 step 1, plan 13.14): the native
//! `verifier::stacked_reduction::verify_stacked_reduction`, up to its final sum.
//!
//! The stacked reduction turns the column-opening claims `t_i` of the batch constraints into one
//! claim about the stacked polynomials at the point `u`, which WHIR then proves:
//!
//! 1. `s_0 = sum_i (t_i.0 + lambda t_i.1) lambda^(2 i)` ([`StackClaimAir`]);
//! 2. the univariate round: `s_0 == |D| (a_0 + a_|D| + ..)` for the round polynomial's
//!    coefficients `a`, and the first sumcheck claim is its value at `u_0` ([`StackUniAir`]);
//! 3. `n_stack` sumcheck rounds (the relation of `whir::WhirSumcheckAir`, built with
//!    `from_groups` over the positions of [`StackLayout`]);
//! 4. the final sum `claim == sum_j q_j(u) coeff_j` with the kernel coefficients `coeff_j`
//!    (`eq` / rotation kernels per slice): not written yet.
//!
//! In the transcript the stacked reduction sits directly before WHIR: `lambda`, the univariate
//! coefficients, `u_0`, per round `s(1)`, `s(2)`, `u_j`, then the stacking openings. With the
//! ZK layer (feature `zk-inner`, inner parameters not `plain`) `gamma`, `zeta_1`, `zeta_2`, `G` and `rho_s` follow `lambda`,
//! and `s_0` has the offset of [`crate::zk::program_offset`]; with linked traces the Keccak GKR
//! comes first ([`crate::keccak::KeccakSection`]).

use openvm_stark_backend::{
    interaction::{BusIndex, InteractionBuilder},
    p3_air::{Air, AirBuilder, BaseAir, BaseAirWithPublicValues, PairBuilder},
    p3_field::PrimeCharacteristicRing,
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    PartitionedBaseAir, SystemParams,
};
use p3_baby_bear::BabyBear;

use crate::{
    ef10::{self, coeffs, Ef10, Ext, D},
    keccak::{KeccakGeometry, KeccakSection},
    zk::{StackZk, ZK_PREFIX},
};

/// Transcript positions (absolute) of the stacked reduction's messages.
#[derive(Clone, Debug)]
pub struct StackLayout {
    pub l_skip: usize,
    pub n_stack: usize,
    pub t_lambda: usize,
    /// Coefficient 0 of the univariate round polynomial; `n_uni` coefficients follow each other.
    pub t_coeffs: usize,
    pub n_uni: usize,
    pub t_u0: usize,
    /// Per sumcheck round: `(s(1), s(2), u_j)`.
    pub rounds: Vec<(usize, usize, usize)>,
    /// The first stacking opening.
    pub t_openings: usize,
    /// The messages of the ZK layer.
    pub zk: Option<StackZk>,
}

impl StackLayout {
    /// `whir_start`: transcript position of the first WHIR operation; `total_width`: stacked
    /// columns of all commitments.
    pub fn new(params: &SystemParams, whir_start: usize, total_width: usize) -> Self {
        let (l_skip, n_stack) = (params.l_skip, params.n_stack);
        let n_uni = 2 * ((1 << l_skip) - 1) + 1;
        let t_openings = whir_start - total_width * D;
        let first_round = t_openings - 3 * D * n_stack;
        let t_u0 = first_round - D;
        let t_coeffs = t_u0 - n_uni * D;
        let zk = crate::inner_zk(params).unwrap_or_else(|e| panic!("{e}")).then(|| StackZk::before(t_coeffs, n_stack));
        Self {
            l_skip,
            n_stack,
            t_lambda: zk.as_ref().map_or(t_coeffs, |z| z.start()) - D,
            t_coeffs,
            n_uni,
            t_u0,
            rounds: (0..n_stack).map(|j| (first_round + 3 * D * j, first_round + 3 * D * j + D, first_round + 3 * D * j + 2 * D)).collect(),
            t_openings,
            zk,
        }
    }

    /// The layout of a proof with the Keccak GKR of `keccak` (unchanged for `None`): its messages
    /// come between `lambda` and `gamma`.
    pub fn with_keccak(mut self, keccak: Option<&KeccakGeometry>) -> Self {
        if let (Some(k), Some(z)) = (keccak, self.zk.as_mut()) {
            let len = KeccakSection::new(0, k.log_instances).end;
            let section = KeccakSection::new(z.t_gamma - len, k.log_instances);
            assert_eq!(section.mask_len, k.mask_len, "Keccak GKR mask segment");
            self.t_lambda = section.start - D;
            z.keccak = Some(section);
        }
        self
    }

    /// `true` = sampled, for every operation from `lambda` to the last opening.
    pub fn is_sample(&self, total_width: usize) -> Vec<bool> {
        let mut ops = vec![true; D];
        if let Some(z) = &self.zk {
            ops.resize(self.t_coeffs - self.t_lambda, false);
            for t in z.samples() {
                ops[t - self.t_lambda..t - self.t_lambda + D].fill(true);
            }
        }
        ops.extend(vec![false; self.n_uni * D]);
        ops.extend(vec![true; D]);
        for _ in 0..self.n_stack {
            ops.extend(vec![false; 2 * D]);
            ops.extend(vec![true; D]);
        }
        ops.extend(vec![false; total_width * D]);
        ops
    }

    /// Adds the transcript lookups of [`StackClaimAir`] (`lambda`), [`StackUniAir`] and the
    /// sumcheck rounds (per base element); the ZK messages are read by the final program.
    pub fn add_lookups(&self, lookups: &mut [u32]) {
        let mut span = |from: usize, to: usize| lookups[from..to].iter_mut().for_each(|x| *x += 1);
        span(self.t_lambda, self.t_lambda + D);
        span(self.t_coeffs, self.t_openings);
    }
}

/// Every intermediate value of the native stacked reduction up to the final sum.
#[derive(Clone, Debug)]
pub struct StackWitness {
    pub lambda: Ef10,
    pub t_claims: Vec<(Ef10, Ef10)>,
    pub s_0: Ef10,
    pub uni_coeffs: Vec<Ef10>,
    /// `u_0 ..= u_n_stack`.
    pub u: Vec<Ef10>,
    /// Per sumcheck round: the claim entering it, `s(1)`, `s(2)`.
    pub rounds: Vec<(Ef10, Ef10, Ef10)>,
    /// The value of the univariate round polynomial at `u_0`.
    pub first_claim: Ef10,
    /// The claim after the last round (the native `final_sum` must equal it).
    pub last_claim: Ef10,
    /// The ZK layer: the offset added to `s_0`.
    pub offset: Option<Ef10>,
}

/// Replays the native stacked reduction on the claims `t_claims` (in the native order). Returns
/// `None` if the univariate round check `s_0 == |D| sum a_{k |D|}` fails.
pub fn stack_witness(sl: &StackLayout, t_claims: &[(Ef10, Ef10)], transcript: &[BabyBear]) -> Option<StackWitness> {
    let (w, accepted) = stack_replay(sl, t_claims, None, transcript);
    accepted.then_some(w)
}

/// As [`stack_witness`], with the ZK offset of `s_0`, returning the witness with the verdict.
pub fn stack_replay(sl: &StackLayout, t_claims: &[(Ef10, Ef10)], offset: Option<Ef10>, transcript: &[BabyBear]) -> (StackWitness, bool) {
    use openvm_stark_backend::poly_common::{horner_eval, interpolate_quadratic_at_012};
    let ext = |at: usize| ef10::from_coeffs(&core::array::from_fn(|k| transcript[at + k]));
    let lambda = ext(sl.t_lambda);
    let mut s_0 = Ef10::ZERO;
    let mut lpow = Ef10::ONE;
    for &(a, b) in t_claims {
        s_0 += (a + b * lambda) * lpow;
        lpow *= lambda * lambda;
    }
    let uni_coeffs: Vec<Ef10> = (0..sl.n_uni).map(|c| ext(sl.t_coeffs + c * D)).collect();
    let order = 1usize << sl.l_skip;
    let sum: Ef10 = uni_coeffs.iter().step_by(order).copied().sum();
    let accepted = s_0 + offset.unwrap_or(Ef10::ZERO) == sum * BabyBear::from_usize(order);
    let mut u = vec![ext(sl.t_u0)];
    let first_claim: Ef10 = horner_eval::<Ef10, Ef10, Ef10>(&uni_coeffs, u[0]);
    let mut claim = first_claim;
    let mut rounds = Vec::with_capacity(sl.n_stack);
    for &(t1, t2, tu) in &sl.rounds {
        let (s1, s2, uj) = (ext(t1), ext(t2), ext(tu));
        rounds.push((claim, s1, s2));
        claim = interpolate_quadratic_at_012(&[claim - s1, s1, s2], uj);
        u.push(uj);
    }
    let w = StackWitness { lambda, t_claims: t_claims.to_vec(), s_0, uni_coeffs, u, rounds, first_claim, last_claim: claim, offset };
    (w, accepted)
}

fn put(row: &mut [BabyBear], at: usize, x: Ef10) {
    row[at..at + D].copy_from_slice(&coeffs(x));
}

// ---------------------------------------------------------------------------------------------
// s_0 from the column-opening claims.
// ---------------------------------------------------------------------------------------------

pub const SC_ACC: usize = 0;
/// `lambda^(2 i)`.
pub const SC_LPOW: usize = D;
pub const SC_LAMBDA: usize = 2 * D;
/// `lambda^2`.
pub const SC_L2: usize = 3 * D;
pub const SC_T0: usize = 4 * D;
pub const SC_T1: usize = 5 * D;
/// `t_0 + lambda t_1`.
pub const SC_M: usize = 6 * D;
/// Main width of [`StackClaimAir`].
pub const STACK_CLAIM_WIDTH: usize = 7 * D;
/// With the ZK layer: the offset on the tail row.
pub const SC_OFF: usize = 7 * D;

const PC_FIRST: usize = 0;
const PC_STEP: usize = 1;
const PC_TAIL: usize = 2;
const PC_INDEX: usize = 3;
/// Transcript position of the claim (when the claims are read from the transcript).
const PC_T: usize = 4;
const PC_WIDTH: usize = 5;

/// `s_0 = sum_i (t_i.0 + lambda t_i.1) lambda^(2 i)` as a running sum: one row per claim and a
/// tail row.
///
/// Buses: transcript bus (`lambda` on the first row, then carried); opening bus (receives
/// `(i, t_i.0[10], t_i.1[10])` from the batch-constraint side, which owns the column openings);
/// stack bus (sends `(0, s_0[10])` on the tail row). With the ZK layer ([`Self::with_zk`]) the
/// tail row receives `(ZK_PREFIX, 3, offset)` on the given output bus and adds it to `s_0`.
pub struct StackClaimAir {
    transcript_bus: BusIndex,
    opening_bus: BusIndex,
    stack_bus: BusIndex,
    t_lambda: usize,
    from_transcript: bool,
    zk_bus: Option<BusIndex>,
    prep: RowMajorMatrix<BabyBear>,
}

impl StackClaimAir {
    pub fn new(transcript_bus: BusIndex, opening_bus: BusIndex, stack_bus: BusIndex, sl: &StackLayout, num_claims: usize) -> Self {
        Self::build(transcript_bus, opening_bus, stack_bus, sl, &vec![0; num_claims], false)
    }

    /// The claims are the column openings in the transcript: claim `i` is at `t_claims[i]` and its
    /// rotation follows it (`stack_final::claim_positions`). No opening bus.
    pub fn from_transcript(transcript_bus: BusIndex, stack_bus: BusIndex, sl: &StackLayout, t_claims: &[usize]) -> Self {
        Self::build(transcript_bus, 0, stack_bus, sl, t_claims, true)
    }

    fn build(transcript_bus: BusIndex, opening_bus: BusIndex, stack_bus: BusIndex, sl: &StackLayout, t_claims: &[usize], from_transcript: bool) -> Self {
        let num_claims = t_claims.len();
        let rows = (num_claims + 1).next_power_of_two();
        let mut prep = vec![BabyBear::ZERO; rows * PC_WIDTH];
        for (i, &t) in t_claims.iter().enumerate() {
            prep[i * PC_WIDTH + PC_FIRST] = BabyBear::from_bool(i == 0);
            prep[i * PC_WIDTH + PC_STEP] = BabyBear::ONE;
            prep[i * PC_WIDTH + PC_INDEX] = BabyBear::from_usize(i);
            prep[i * PC_WIDTH + PC_T] = BabyBear::from_usize(t);
        }
        prep[num_claims * PC_WIDTH + PC_TAIL] = BabyBear::ONE;
        Self { transcript_bus, opening_bus, stack_bus, t_lambda: sl.t_lambda, from_transcript, zk_bus: None, prep: RowMajorMatrix::new(prep, PC_WIDTH) }
    }

    /// The ZK layer: the offset of `s_0` is received on `out_bus`.
    pub fn with_zk(mut self, out_bus: BusIndex) -> Self {
        self.zk_bus = Some(out_bus);
        self
    }
}

impl BaseAirWithPublicValues<BabyBear> for StackClaimAir {}
impl PartitionedBaseAir<BabyBear> for StackClaimAir {}
impl BaseAir<BabyBear> for StackClaimAir {
    fn width(&self) -> usize {
        STACK_CLAIM_WIDTH + if self.zk_bus.is_some() { D } else { 0 }
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for StackClaimAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let pl = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let (lr, nr) = (main.row_slice(0).unwrap(), main.row_slice(1).unwrap());
        let local: &[AB::Var] = &lr;
        let next: &[AB::Var] = &nr;
        let at = |col: usize| -> Ext<AB::Expr> { ef10::read(local, col) };
        let (acc, lpow, lambda, l2, t0, t1, m) = (at(SC_ACC), at(SC_LPOW), at(SC_LAMBDA), at(SC_L2), at(SC_T0), at(SC_T1), at(SC_M));
        let (first, step, tail) = (p[PC_FIRST].clone(), p[PC_STEP].clone(), p[PC_TAIL].clone());

        ef10::assert_eq(builder, &l2, &ef10::mul(&lambda, &lambda));
        ef10::assert_eq(builder, &m, &ef10::add(&t0, &ef10::mul(&lambda, &t1)));
        ef10::assert_eq_when(builder, &first, &lpow, &ef10::one());
        ef10::assert_eq_when(builder, &first, &acc, &ef10::from_base(AB::Expr::ZERO));
        // The tail follows the last claim, so no transition selector is needed.
        ef10::assert_eq_when(builder, &step, &ef10::read(next, SC_ACC), &ef10::add(&acc, &ef10::mul(&m, &lpow)));
        ef10::assert_eq_when(builder, &step, &ef10::read(next, SC_LPOW), &ef10::mul(&lpow, &l2));
        // `lambda` is the same on every row (padding included); the first row binds it.
        let next_lambda: Ext<AB::Expr> = ef10::read(next, SC_LAMBDA);
        for k in 0..D {
            builder.when_transition().assert_zero(next_lambda[k].clone() - lambda[k].clone());
            builder.push_interaction(self.transcript_bus, [AB::Expr::from_usize(self.t_lambda + k), lambda[k].clone()], first.clone(), 1);
        }
        if self.from_transcript {
            for k in 0..D {
                let at = p[PC_T].clone() + AB::Expr::from_usize(k);
                builder.push_interaction(self.transcript_bus, [at.clone(), t0[k].clone()], step.clone(), 1);
                builder.push_interaction(self.transcript_bus, [at + AB::Expr::from_usize(D), t1[k].clone()], step.clone(), 1);
            }
        } else {
            let mut claim = vec![p[PC_INDEX].clone()];
            claim.extend(t0.iter().cloned());
            claim.extend(t1.iter().cloned());
            builder.push_interaction(self.opening_bus, claim, -step, 1);
        }
        let mut s_0 = vec![AB::Expr::ZERO];
        if let Some(bus) = self.zk_bus {
            let off = at(SC_OFF);
            let mut message = vec![AB::Expr::from_u32(ZK_PREFIX), AB::Expr::from_u32(3)];
            message.extend(off.iter().cloned());
            builder.push_interaction(bus, message, -tail.clone(), 1);
            s_0.extend(ef10::add(&acc, &off));
        } else {
            s_0.extend(acc.iter().cloned());
        }
        builder.push_interaction(self.stack_bus, s_0, tail, 1);
    }
}

/// Main trace of [`StackClaimAir`] and `s_0`.
pub fn stack_claim_trace(w: &StackWitness) -> (RowMajorMatrix<BabyBear>, Ef10) {
    let rows = (w.t_claims.len() + 1).next_power_of_two();
    let width = STACK_CLAIM_WIDTH + if w.offset.is_some() { D } else { 0 };
    let mut values = vec![BabyBear::ZERO; rows * width];
    let l2 = w.lambda * w.lambda;
    let (mut acc, mut lpow) = (Ef10::ZERO, Ef10::ONE);
    for r in 0..rows {
        let row = &mut values[r * width..(r + 1) * width];
        put(row, SC_LAMBDA, w.lambda);
        put(row, SC_L2, l2);
        if r <= w.t_claims.len() {
            put(row, SC_ACC, acc);
            put(row, SC_LPOW, lpow);
        }
        if let Some(&(t0, t1)) = w.t_claims.get(r) {
            let m = t0 + w.lambda * t1;
            put(row, SC_T0, t0);
            put(row, SC_T1, t1);
            put(row, SC_M, m);
            acc += m * lpow;
            lpow *= l2;
        } else if r == w.t_claims.len() {
            if let Some(off) = w.offset {
                put(row, SC_OFF, off);
            }
        }
    }
    (RowMajorMatrix::new(values, width), acc)
}

// ---------------------------------------------------------------------------------------------
// The univariate round.
// ---------------------------------------------------------------------------------------------

pub const SU_COEFF: usize = 0;
/// Horner accumulator (coefficients from the highest down).
pub const SU_H: usize = D;
pub const SU_U0: usize = 2 * D;
/// Sum of the coefficients whose index is a multiple of `|D|`, so far.
pub const SU_SUM: usize = 3 * D;
/// Main width of [`StackUniAir`].
pub const STACK_UNI_WIDTH: usize = 4 * D;

const PU_FIRST: usize = 0;
/// A coefficient row other than the first.
const PU_CONT: usize = 1;
/// The coefficient's index is a multiple of `|D|`.
const PU_SEL: usize = 2;
const PU_TAIL: usize = 3;
const PU_ACTIVE: usize = 4;
const PU_T_COEFF: usize = 5;

/// The univariate round: one row per coefficient of the round polynomial, from the highest down,
/// and a tail row. Checks `s_0 == |D| sum_k a_{k |D|}` and evaluates the polynomial at `u_0`.
///
/// Buses: transcript bus (the coefficients, `u_0` on the first row); stack bus (receives
/// `(0, s_0[10])`); claim bus (sends `(0, 0, s(u_0)[10])`, the claim entering the sumcheck rounds).
pub struct StackUniAir {
    transcript_bus: BusIndex,
    stack_bus: BusIndex,
    claim_bus: BusIndex,
    t_u0: usize,
    order: usize,
    prep: RowMajorMatrix<BabyBear>,
}

impl StackUniAir {
    pub fn new(transcript_bus: BusIndex, stack_bus: BusIndex, claim_bus: BusIndex, sl: &StackLayout) -> Self {
        Self::with_positions(transcript_bus, stack_bus, claim_bus, sl.t_coeffs, sl.n_uni, sl.t_u0, sl.l_skip)
    }

    /// The same relation for any univariate round over the skip domain (batch constraints use it
    /// too): `n_uni` coefficients from `t_coeffs`, the challenge at `t_u0`.
    pub fn with_positions(
        transcript_bus: BusIndex,
        stack_bus: BusIndex,
        claim_bus: BusIndex,
        t_coeffs: usize,
        n_uni: usize,
        t_u0: usize,
        l_skip: usize,
    ) -> Self {
        let order = 1usize << l_skip;
        let rows = (n_uni + 1).next_power_of_two();
        let mut prep = vec![BabyBear::ZERO; rows * 6];
        for i in 0..n_uni {
            let c = n_uni - 1 - i;
            let p = &mut prep[i * 6..(i + 1) * 6];
            p[PU_FIRST] = BabyBear::from_bool(i == 0);
            p[PU_CONT] = BabyBear::from_bool(i > 0);
            p[PU_SEL] = BabyBear::from_bool(c % order == 0);
            p[PU_ACTIVE] = BabyBear::ONE;
            p[PU_T_COEFF] = BabyBear::from_usize(t_coeffs + c * D);
        }
        prep[n_uni * 6 + PU_TAIL] = BabyBear::ONE;
        Self { transcript_bus, stack_bus, claim_bus, t_u0, order, prep: RowMajorMatrix::new(prep, 6) }
    }
}

impl BaseAirWithPublicValues<BabyBear> for StackUniAir {}
impl PartitionedBaseAir<BabyBear> for StackUniAir {}
impl BaseAir<BabyBear> for StackUniAir {
    fn width(&self) -> usize {
        STACK_UNI_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for StackUniAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let (pl, pn) = (prep.row_slice(0).unwrap(), prep.row_slice(1).unwrap());
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let pn: Vec<AB::Expr> = pn.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let (lr, nr) = (main.row_slice(0).unwrap(), main.row_slice(1).unwrap());
        let local: &[AB::Var] = &lr;
        let next: &[AB::Var] = &nr;
        let (coeff, h, u0, sum): (Ext<AB::Expr>, Ext<AB::Expr>, Ext<AB::Expr>, Ext<AB::Expr>) =
            (ef10::read(local, SU_COEFF), ef10::read(local, SU_H), ef10::read(local, SU_U0), ef10::read(local, SU_SUM));
        let (next_coeff, next_h, next_u0, next_sum): (Ext<AB::Expr>, Ext<AB::Expr>, Ext<AB::Expr>, Ext<AB::Expr>) =
            (ef10::read(next, SU_COEFF), ef10::read(next, SU_H), ef10::read(next, SU_U0), ef10::read(next, SU_SUM));
        let first = p[PU_FIRST].clone();

        ef10::assert_eq_when(builder, &first, &h, &coeff);
        ef10::assert_eq_when(builder, &first, &sum, &ef10::scale(&coeff, &p[PU_SEL]));
        // Continuation and tail rows are never the first row of the trace.
        let (cont, tail) = (pn[PU_CONT].clone(), pn[PU_TAIL].clone());
        ef10::assert_eq_when(builder, &cont, &next_h, &ef10::add(&ef10::mul(&h, &u0), &next_coeff));
        ef10::assert_eq_when(builder, &cont, &next_sum, &ef10::add(&sum, &ef10::scale(&next_coeff, &pn[PU_SEL])));
        ef10::assert_eq_when(builder, &tail, &next_h, &h);
        ef10::assert_eq_when(builder, &tail, &next_sum, &sum);
        for k in 0..D {
            builder.when_transition().assert_zero(next_u0[k].clone() - u0[k].clone());
            builder.push_interaction(self.transcript_bus, [AB::Expr::from_usize(self.t_u0 + k), u0[k].clone()], first.clone(), 1);
            builder.push_interaction(
                self.transcript_bus,
                [p[PU_T_COEFF].clone() + AB::Expr::from_usize(k), coeff[k].clone()],
                p[PU_ACTIVE].clone(),
                1,
            );
        }
        let mut s_0 = vec![AB::Expr::ZERO];
        s_0.extend(ef10::scale(&sum, &AB::Expr::from_usize(self.order)));
        builder.push_interaction(self.stack_bus, s_0, -p[PU_TAIL].clone(), 1);
        let mut claim = vec![AB::Expr::ZERO, AB::Expr::ZERO];
        claim.extend(h.iter().cloned());
        builder.push_interaction(self.claim_bus, claim, p[PU_TAIL].clone(), 1);
    }
}

/// Main trace of [`StackUniAir`]; returns the trace, `sum_k a_{k |D|}` and the value at `u_0`.
pub fn stack_uni_trace(sl: &StackLayout, w: &StackWitness) -> (RowMajorMatrix<BabyBear>, Ef10, Ef10) {
    uni_trace(&w.uni_coeffs, w.u[0], sl.l_skip)
}

/// Main trace of [`StackUniAir`] for the coefficients and the challenge `u0`; returns the trace,
/// `sum_k a_{k |D|}` and the value at `u0`.
pub fn uni_trace(uni_coeffs: &[Ef10], u0: Ef10, l_skip: usize) -> (RowMajorMatrix<BabyBear>, Ef10, Ef10) {
    let n_uni = uni_coeffs.len();
    let rows = (n_uni + 1).next_power_of_two();
    let order = 1usize << l_skip;
    let mut values = vec![BabyBear::ZERO; rows * STACK_UNI_WIDTH];
    let (mut h, mut sum) = (Ef10::ZERO, Ef10::ZERO);
    for r in 0..rows {
        let row = &mut values[r * STACK_UNI_WIDTH..(r + 1) * STACK_UNI_WIDTH];
        put(row, SU_U0, u0);
        if r < n_uni {
            let c = n_uni - 1 - r;
            let coeff = uni_coeffs[c];
            h = h * u0 + coeff;
            if c % order == 0 {
                sum += coeff;
            }
            put(row, SU_COEFF, coeff);
        }
        if r <= n_uni {
            put(row, SU_H, h);
            put(row, SU_SUM, sum);
        }
    }
    (RowMajorMatrix::new(values, STACK_UNI_WIDTH), sum, h)
}
