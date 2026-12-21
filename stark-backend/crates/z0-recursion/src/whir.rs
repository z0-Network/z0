//! WHIR verifier logic (M5 step 1, plan 13.14), first parts: the transcript layout of the native
//! `verifier::whir::verify_whir` and its sumcheck rounds.
//!
//! [`WhirLayout`] lists, for one parameter set, where every WHIR message sits in the Fiat-Shamir
//! transcript, relative to the first WHIR operation. The verifier AIRs take their challenges and
//! bind the proof's values by looking these positions up on the transcript bus.
//!
//! [`WhirSumcheckAir`] proves the claim updates of the `k_whir` sumcheck rounds of every WHIR
//! round: with the prover's evaluations `ev1 = s(1)`, `ev2 = s(2)` and the challenge `alpha`,
//! `claim' = s(alpha)` for the quadratic `s` through `(0, claim - ev1), (1, ev1), (2, ev2)`
//! (`interpolate_quadratic_at_012`). Between WHIR rounds the claim changes by the query batching;
//! the first claim of a round is received from, and the last one sent to, the claim bus as
//! `(round, 0 | 1, claim[10])`.
//!
//! Only parameter sets without grinding are supported (all z0 PQ presets): with zero proof-of-work
//! bits the native transcript absorbs no witness.

use openvm_stark_backend::{
    interaction::{BusIndex, InteractionBuilder},
    p3_air::{Air, AirBuilder, BaseAir, BaseAirWithPublicValues, PairBuilder},
    p3_field::{Field, PrimeCharacteristicRing},
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    PartitionedBaseAir, SystemParams,
};
use p3_baby_bear::BabyBear;

use crate::{
    ef10::{self, coeffs, Ef10, Ext, D},
    poseidon2_24::DIGEST,
};

/// Transcript positions of one WHIR round, relative to the start of WHIR.
#[derive(Clone, Debug, Default)]
pub struct WhirRoundLayout {
    /// Per sumcheck round: `(ev1, ev2, alpha)`, 10 positions each.
    pub sumcheck: Vec<(usize, usize, usize)>,
    /// The folded codeword's commitment (16), the out-of-domain point (10) and value (10); not in
    /// the final round.
    pub commit_z0_y0: Option<(usize, usize, usize)>,
    /// The final polynomial's coefficients (10 each); final round only.
    pub final_poly: Option<usize>,
    /// The query index samples, one position each.
    pub queries: usize,
    pub num_queries: usize,
    /// Bits of a query index of this round (`log2` of the folded domain size).
    pub query_bits: usize,
    /// The batching challenge (10).
    pub gamma: usize,
}

/// Transcript positions of the WHIR messages for a parameter set.
#[derive(Clone, Debug)]
pub struct WhirLayout {
    pub k_whir: usize,
    pub log_final_poly_len: usize,
    /// The commitment-batching challenge (10).
    pub mu: usize,
    pub rounds: Vec<WhirRoundLayout>,
    /// `true` = sampled, for every WHIR transcript operation.
    pub is_sample: Vec<bool>,
}

impl WhirLayout {
    pub fn new(params: &SystemParams) -> Self {
        assert!(
            params.whir.mu_pow_bits == 0 && params.whir.folding_pow_bits == 0 && params.whir.query_phase_pow_bits == 0,
            "the WHIR verifier circuit supports parameter sets without grinding only"
        );
        let k_whir = params.k_whir();
        let num_rounds = params.num_whir_rounds();
        let log_final_poly_len = params.log_final_poly_len();
        let mut ops: Vec<bool> = Vec::new();
        let mut take = |n: usize, sample: bool| {
            let at = ops.len();
            ops.extend(core::iter::repeat_n(sample, n));
            at
        };
        let mu = take(D, true);
        let mut log_domain = params.l_skip + params.n_stack + params.log_blowup;
        let mut rounds = Vec::with_capacity(num_rounds);
        for r in 0..num_rounds {
            let mut round = WhirRoundLayout::default();
            for _ in 0..k_whir {
                let ev1 = take(D, false);
                let ev2 = take(D, false);
                let alpha = take(D, true);
                round.sumcheck.push((ev1, ev2, alpha));
            }
            if r == num_rounds - 1 {
                round.final_poly = Some(take(D << log_final_poly_len, false));
            } else {
                let commit = take(DIGEST, false);
                let z0 = take(D, true);
                let y0 = take(D, false);
                round.commit_z0_y0 = Some((commit, z0, y0));
            }
            round.num_queries = params.whir.rounds[r].num_queries;
            round.query_bits = log_domain - k_whir;
            round.queries = take(round.num_queries, true);
            round.gamma = take(D, true);
            rounds.push(round);
            log_domain -= 1;
        }
        Self { k_whir, log_final_poly_len, mu, rounds, is_sample: ops }
    }

    /// Number of WHIR transcript operations.
    pub fn len(&self) -> usize {
        self.is_sample.len()
    }

    pub fn is_empty(&self) -> bool {
        self.is_sample.is_empty()
    }

    /// Sumcheck rounds in total.
    pub fn num_sumcheck_rounds(&self) -> usize {
        self.rounds.len() * self.k_whir
    }
}

pub const COL_CLAIM: usize = 0;
pub const COL_EV1: usize = D;
pub const COL_EV2: usize = 2 * D;
pub const COL_ALPHA: usize = 3 * D;
/// `h = p alpha + q`, the inner Horner step.
pub const COL_H: usize = 4 * D;
/// `out = h alpha + (claim - ev1)`, the next claim.
pub const COL_OUT: usize = 5 * D;
/// Main width of [`WhirSumcheckAir`].
pub const SUMCHECK_WIDTH: usize = 6 * D;

const P_ACTIVE: usize = 0;
const P_CHAIN: usize = 1;
const P_FIRST: usize = 2;
const P_LAST: usize = 3;
const P_ROUND: usize = 4;
const P_T_EV1: usize = 5;
const P_T_EV2: usize = 6;
const P_T_ALPHA: usize = 7;
/// Preprocessed width of [`WhirSumcheckAir`].
pub const SUMCHECK_PREP_WIDTH: usize = 8;

/// `s(x)` for the quadratic through `(0, claim - ev1), (1, ev1), (2, ev2)`, as the two Horner
/// steps `h = p x + q`, `s = h x + (claim - ev1)`.
fn sumcheck_step<E: PrimeCharacteristicRing>(claim: &Ext<E>, ev1: &Ext<E>, ev2: &Ext<E>, x: &Ext<E>, inv2: &E) -> (Ext<E>, Ext<E>, Ext<E>) {
    let ev0 = ef10::sub(claim, ev1);
    let s1 = ef10::sub(ev1, &ev0);
    let s2 = ef10::sub(ev2, ev1);
    let p = ef10::scale(&ef10::sub(&s2, &s1), inv2);
    let q = ef10::sub(&s1, &p);
    let h = ef10::add(&ef10::mul(&p, x), &q);
    (h, ev0, q)
}

/// The sumcheck claim updates of all WHIR rounds; one row per sumcheck round.
pub struct WhirSumcheckAir {
    transcript_bus: BusIndex,
    claim_bus: BusIndex,
    prep: RowMajorMatrix<BabyBear>,
}

/// The sumcheck rounds of one chain: `groups[g]` lists `(ev1, ev2, alpha)` transcript positions
/// (absolute) of consecutive rounds whose claims chain; the group receives `(g, 0, claim)` and
/// sends `(g, 1, claim)`.
impl WhirSumcheckAir {
    /// `whir_start`: transcript position of the first WHIR operation.
    pub fn new(transcript_bus: BusIndex, claim_bus: BusIndex, layout: &WhirLayout, whir_start: usize) -> Self {
        let groups: Vec<Vec<(usize, usize, usize)>> = layout
            .rounds
            .iter()
            .map(|r| r.sumcheck.iter().map(|&(a, b, c)| (whir_start + a, whir_start + b, whir_start + c)).collect())
            .collect();
        Self::from_groups(transcript_bus, claim_bus, &groups)
    }

    /// The same relation for any chained sumcheck with quadratic round polynomials given by their
    /// evaluations at 1 and 2 (the stacked reduction uses it too).
    pub fn from_groups(transcript_bus: BusIndex, claim_bus: BusIndex, groups: &[Vec<(usize, usize, usize)>]) -> Self {
        let rows = groups.iter().map(|g| g.len()).sum::<usize>().next_power_of_two();
        let mut prep = vec![BabyBear::ZERO; rows * SUMCHECK_PREP_WIDTH];
        let mut row = 0;
        for (r, group) in groups.iter().enumerate() {
            for (i, &(ev1, ev2, alpha)) in group.iter().enumerate() {
                let p = &mut prep[row * SUMCHECK_PREP_WIDTH..(row + 1) * SUMCHECK_PREP_WIDTH];
                p[P_ACTIVE] = BabyBear::ONE;
                p[P_CHAIN] = BabyBear::from_bool(i + 1 < group.len());
                p[P_FIRST] = BabyBear::from_bool(i == 0);
                p[P_LAST] = BabyBear::from_bool(i + 1 == group.len());
                p[P_ROUND] = BabyBear::from_usize(r);
                p[P_T_EV1] = BabyBear::from_usize(ev1);
                p[P_T_EV2] = BabyBear::from_usize(ev2);
                p[P_T_ALPHA] = BabyBear::from_usize(alpha);
                row += 1;
            }
        }
        Self { transcript_bus, claim_bus, prep: RowMajorMatrix::new(prep, SUMCHECK_PREP_WIDTH) }
    }
}

impl BaseAirWithPublicValues<BabyBear> for WhirSumcheckAir {}
impl PartitionedBaseAir<BabyBear> for WhirSumcheckAir {}
impl BaseAir<BabyBear> for WhirSumcheckAir {
    fn width(&self) -> usize {
        SUMCHECK_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for WhirSumcheckAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let pl = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let (lr, nr) = (main.row_slice(0).unwrap(), main.row_slice(1).unwrap());
        let local: &[AB::Var] = &lr;
        let next: &[AB::Var] = &nr;
        let claim: Ext<AB::Expr> = ef10::read(local, COL_CLAIM);
        let ev1: Ext<AB::Expr> = ef10::read(local, COL_EV1);
        let ev2: Ext<AB::Expr> = ef10::read(local, COL_EV2);
        let alpha: Ext<AB::Expr> = ef10::read(local, COL_ALPHA);
        let h: Ext<AB::Expr> = ef10::read(local, COL_H);
        let out: Ext<AB::Expr> = ef10::read(local, COL_OUT);
        let inv2 = AB::Expr::from(BabyBear::TWO.inverse());

        // All-zero padding rows satisfy both relations.
        let (h_expected, ev0, _) = sumcheck_step(&claim, &ev1, &ev2, &alpha, &inv2);
        ef10::assert_eq(builder, &h, &h_expected);
        ef10::assert_eq(builder, &out, &ef10::add(&ef10::mul(&h, &alpha), &ev0));
        // Within a WHIR round the next sumcheck round starts from this claim.
        let next_claim: Ext<AB::Expr> = ef10::read(next, COL_CLAIM);
        for k in 0..D {
            builder.when_transition().assert_zero(p[P_CHAIN].clone() * (next_claim[k].clone() - out[k].clone()));
        }

        for k in 0..D {
            let at = AB::Expr::from_usize(k);
            builder.push_interaction(self.transcript_bus, [p[P_T_EV1].clone() + at.clone(), ev1[k].clone()], p[P_ACTIVE].clone(), 1);
            builder.push_interaction(self.transcript_bus, [p[P_T_EV2].clone() + at.clone(), ev2[k].clone()], p[P_ACTIVE].clone(), 1);
            builder.push_interaction(self.transcript_bus, [p[P_T_ALPHA].clone() + at, alpha[k].clone()], p[P_ACTIVE].clone(), 1);
        }
        let mut first: Vec<AB::Expr> = vec![p[P_ROUND].clone(), AB::Expr::ZERO];
        first.extend(claim.iter().cloned());
        builder.push_interaction(self.claim_bus, first, -p[P_FIRST].clone(), 1);
        let mut last: Vec<AB::Expr> = vec![p[P_ROUND].clone(), AB::Expr::ONE];
        last.extend(out.iter().cloned());
        builder.push_interaction(self.claim_bus, last, p[P_LAST].clone(), 1);
    }
}

/// The values of one sumcheck round.
#[derive(Clone, Copy, Debug)]
pub struct SumcheckRound {
    pub claim: Ef10,
    pub ev1: Ef10,
    pub ev2: Ef10,
    pub alpha: Ef10,
}

/// Main trace of [`WhirSumcheckAir`] (rounds in protocol order) and the claim after each round.
pub fn sumcheck_trace(rounds: &[SumcheckRound]) -> (RowMajorMatrix<BabyBear>, Vec<Ef10>) {
    let rows = rounds.len().next_power_of_two();
    let inv2 = BabyBear::TWO.inverse();
    let mut values = vec![BabyBear::ZERO; rows * SUMCHECK_WIDTH];
    let mut outs = Vec::with_capacity(rounds.len());
    for (r, round) in rounds.iter().enumerate() {
        let (claim, ev1, ev2, alpha) = (coeffs(round.claim), coeffs(round.ev1), coeffs(round.ev2), coeffs(round.alpha));
        let (h, ev0, _) = sumcheck_step(&claim, &ev1, &ev2, &alpha, &inv2);
        let out = ef10::add(&ef10::mul(&h, &alpha), &ev0);
        let row = &mut values[r * SUMCHECK_WIDTH..(r + 1) * SUMCHECK_WIDTH];
        row[COL_CLAIM..COL_CLAIM + D].copy_from_slice(&claim);
        row[COL_EV1..COL_EV1 + D].copy_from_slice(&ev1);
        row[COL_EV2..COL_EV2 + D].copy_from_slice(&ev2);
        row[COL_ALPHA..COL_ALPHA + D].copy_from_slice(&alpha);
        row[COL_H..COL_H + D].copy_from_slice(&h);
        row[COL_OUT..COL_OUT + D].copy_from_slice(&out);
        outs.push(ef10::from_coeffs(&out));
    }
    (RowMajorMatrix::new(values, SUMCHECK_WIDTH), outs)
}

/// One in-domain query of a WHIR round, as the native verifier computes it.
#[derive(Clone, Debug)]
pub struct WhirQueryWitness {
    pub index: u64,
    /// `omega^index` in the round's domain; the query point is `zi = zi_root^(2^k)`.
    pub zi_root: BabyBear,
    pub zi: BabyBear,
    /// The `2^k` codeword values of the coset (in round 0, the opened rows batched with `mu`).
    pub values: Vec<Ef10>,
    /// The folded value at `zi`.
    pub yi: Ef10,
}

/// One WHIR round, as the native verifier computes it.
#[derive(Clone, Debug)]
pub struct WhirRoundWitness {
    pub sumcheck: Vec<SumcheckRound>,
    pub alphas: Vec<Ef10>,
    pub claim_in: Ef10,
    pub claim_after_sumcheck: Ef10,
    /// The out-of-domain point and value (not in the final round).
    pub z0_y0: Option<(Ef10, Ef10)>,
    pub queries: Vec<WhirQueryWitness>,
    pub gamma: Ef10,
    /// The claim after the query batching.
    pub claim_out: Ef10,
}

/// Every intermediate value of the native `verify_whir`, up to its final check.
#[derive(Clone, Debug)]
pub struct WhirWitness {
    pub mu: Ef10,
    pub rounds: Vec<WhirRoundWitness>,
}

fn ext_at(transcript: &[BabyBear], at: usize) -> Ef10 {
    ef10::from_coeffs(&core::array::from_fn(|k| transcript[at + k]))
}

/// Replays the native `verify_whir` (without Merkle paths and the final check) on a proof.
/// `transcript` holds the transcript log values from the first WHIR operation on; challenges are
/// read from it, and the proof's observed values are checked against it.
pub fn whir_witness<SC>(
    params: &SystemParams,
    layout: &WhirLayout,
    proof: &openvm_stark_backend::proof::WhirProof<SC>,
    stacking_openings: &[Vec<Ef10>],
    transcript: &[BabyBear],
) -> WhirWitness
where
    SC: openvm_stark_backend::StarkProtocolConfig<F = BabyBear, EF = Ef10>,
{
    use openvm_stark_backend::{
        p3_field::{PrimeField64, TwoAdicField},
        verifier::whir::binary_k_fold,
    };
    assert_eq!(transcript.len(), layout.len(), "transcript slice does not match the WHIR layout");
    let k_whir = layout.k_whir;
    let mu = ext_at(transcript, layout.mu);
    let total_width: usize = stacking_openings.iter().map(|v| v.len()).sum();
    let mu_pows: Vec<Ef10> = mu.powers().take(total_width).collect();
    let mut claim =
        stacking_openings.iter().flatten().zip(&mu_pows).fold(Ef10::ZERO, |acc, (&opening, &mu_pow)| acc + mu_pow * opening);
    let mut log_domain = params.l_skip + params.n_stack + params.log_blowup;
    let mut polys = proof.whir_sumcheck_polys.iter();
    let mut rounds = Vec::with_capacity(layout.rounds.len());
    for (r, lr) in layout.rounds.iter().enumerate() {
        let claim_in = claim;
        let mut sumcheck = Vec::with_capacity(k_whir);
        let mut alphas = Vec::with_capacity(k_whir);
        for &(t_ev1, t_ev2, t_alpha) in &lr.sumcheck {
            let &[ev1, ev2] = polys.next().expect("sumcheck polynomial");
            assert_eq!(ext_at(transcript, t_ev1), ev1, "transcript layout: ev1");
            assert_eq!(ext_at(transcript, t_ev2), ev2, "transcript layout: ev2");
            let alpha = ext_at(transcript, t_alpha);
            sumcheck.push(SumcheckRound { claim, ev1, ev2, alpha });
            let ev0 = claim - ev1;
            claim = openvm_stark_backend::poly_common::interpolate_quadratic_at_012(&[ev0, ev1, ev2], alpha);
            alphas.push(alpha);
        }
        let claim_after_sumcheck = claim;
        let z0_y0 = lr.commit_z0_y0.map(|(_, t_z0, t_y0)| {
            let y0 = proof.ood_values[r];
            assert_eq!(ext_at(transcript, t_y0), y0, "transcript layout: y0");
            (ext_at(transcript, t_z0), y0)
        });
        if let Some(t_final) = lr.final_poly {
            for (i, c) in proof.final_poly.iter().enumerate() {
                assert_eq!(ext_at(transcript, t_final + i * D), *c, "transcript layout: final polynomial");
            }
        }
        let omega = BabyBear::two_adic_generator(log_domain);
        let mut queries = Vec::with_capacity(lr.num_queries);
        for q in 0..lr.num_queries {
            let index = transcript[lr.queries + q].as_canonical_u64() & ((1u64 << lr.query_bits) - 1);
            let zi_root = omega.exp_u64(index);
            let zi = zi_root.exp_power_of_2(k_whir);
            let values: Vec<Ef10> = if r == 0 {
                let mut vals = vec![Ef10::ZERO; 1 << k_whir];
                let mut mu_pow = mu_pows.iter();
                for (rows_per_query, openings) in proof.initial_round_opened_rows.iter().zip(stacking_openings) {
                    let rows = &rows_per_query[q];
                    for c in 0..openings.len() {
                        let mu_pow = *mu_pow.next().unwrap();
                        for j in 0..1 << k_whir {
                            vals[j] += mu_pow * rows[j][c];
                        }
                    }
                }
                vals
            } else {
                proof.codeword_opened_values[r - 1][q].clone()
            };
            let yi = binary_k_fold::<BabyBear, Ef10>(values.clone(), &alphas, zi_root);
            queries.push(WhirQueryWitness { index, zi_root, zi, values, yi });
        }
        let gamma = ext_at(transcript, lr.gamma);
        if let Some((_, y0)) = z0_y0 {
            claim += y0 * gamma;
        }
        for (q, gamma_pow) in queries.iter().zip(gamma.powers().skip(2)) {
            claim += q.yi * gamma_pow;
        }
        rounds.push(WhirRoundWitness { sumcheck, alphas, claim_in, claim_after_sumcheck, z0_y0, queries, gamma, claim_out: claim });
        log_domain -= 1;
    }
    WhirWitness { mu, rounds }
}

// ---------------------------------------------------------------------------------------------
// Query folding.
// ---------------------------------------------------------------------------------------------

/// The `k`-fold binary fold of one query (the native `binary_k_fold`), one row per query.
///
/// With `x = zi_root` and the coset values `v_0 .. v_{2^k - 1}`, fold level `j` maps the
/// `2^(k-j)` values of the previous level to `2^(k-j-1)`:
///
/// `out_i = lo_i + (alpha_j - t)(lo_i - hi_i) / (2 t)`, `t = w^(i 2^j) x^(2^j)`,
///
/// with `w` the generator of the order-`2^k` subgroup. The row constrains
/// `2 t (out_i - lo_i) = (alpha_j - t)(lo_i - hi_i)`; `t != 0` because `x` is a power of the
/// domain generator (query bus).
///
/// Buses:
/// * transcript bus: looks up `alpha_0 .. alpha_{k-1}` of the round;
/// * query bus: receives `(round, query, x)` from the query-index logic;
/// * value bus: receives `(round, query, j, v_j[10])`, the codeword values of the coset (from the
///   initial-round batching in round 0, from the leaf hashing of the opened values later);
/// * fold bus: sends `(round, query, zi, yi[10])` with `zi = x^(2^k)` to the query batching and
///   the final check.
///
/// Main: `v[2^k][10]`, `alpha[k][10]`, the fold outputs level by level, `x^(2^j)` for
/// `j = 0 ..= k`. Preprocessed: `active`, `round`, `query`, `t_alpha[k]`.
pub struct WhirFoldAir {
    k: usize,
    transcript_bus: BusIndex,
    query_bus: BusIndex,
    value_bus: BusIndex,
    fold_bus: BusIndex,
    /// Added to the round number on the value bus (see [`crate::whir_hash::HashBase`]).
    value_round: usize,
    prep: RowMajorMatrix<BabyBear>,
}

/// Column layout of [`WhirFoldAir`] for folding factor `k`.
#[derive(Clone, Copy, Debug)]
pub struct FoldCols {
    pub k: usize,
}

impl FoldCols {
    /// Coset value `j`.
    pub fn value(&self, j: usize) -> usize {
        j * D
    }
    pub fn alpha(&self, j: usize) -> usize {
        ((1 << self.k) + j) * D
    }
    /// Output `i` of fold level `j` (`i < 2^(k-j-1)`).
    pub fn out(&self, j: usize, i: usize) -> usize {
        // Levels 0 .. j hold 2^(k-1) + .. + 2^(k-j) outputs.
        let before = (1usize << self.k) - (1usize << (self.k - j));
        ((1 << self.k) + self.k + before + i) * D
    }
    /// `x^(2^j)`, `j <= k`.
    pub fn x_pow(&self, j: usize) -> usize {
        ((1 << self.k) + self.k + (1 << self.k) - 1) * D + j
    }
    pub fn width(&self) -> usize {
        self.x_pow(self.k) + 1
    }
}

const PF_ACTIVE: usize = 0;
const PF_ROUND: usize = 1;
const PF_QUERY: usize = 2;
const PF_T_ALPHA: usize = 3;

impl WhirFoldAir {
    pub fn new(
        transcript_bus: BusIndex,
        query_bus: BusIndex,
        value_bus: BusIndex,
        fold_bus: BusIndex,
        layout: &WhirLayout,
        whir_start: usize,
    ) -> Self {
        let k = layout.k_whir;
        let prep_width = PF_T_ALPHA + k;
        let total: usize = layout.rounds.iter().map(|r| r.num_queries).sum();
        let rows = total.next_power_of_two();
        let mut prep = vec![BabyBear::ZERO; rows * prep_width];
        let mut row = 0;
        for (r, round) in layout.rounds.iter().enumerate() {
            for q in 0..round.num_queries {
                let p = &mut prep[row * prep_width..(row + 1) * prep_width];
                p[PF_ACTIVE] = BabyBear::ONE;
                p[PF_ROUND] = BabyBear::from_usize(r);
                p[PF_QUERY] = BabyBear::from_usize(q);
                for (j, &(_, _, alpha)) in round.sumcheck.iter().enumerate() {
                    p[PF_T_ALPHA + j] = BabyBear::from_usize(whir_start + alpha);
                }
                row += 1;
            }
        }
        Self { k, transcript_bus, query_bus, value_bus, fold_bus, value_round: 0, prep: RowMajorMatrix::new(prep, prep_width) }
    }

    /// The same AIR for a circuit whose rounds start at `round` on the value bus.
    pub fn with_value_round(mut self, round: usize) -> Self {
        self.value_round = round;
        self
    }

    pub fn cols(&self) -> FoldCols {
        FoldCols { k: self.k }
    }
}

impl BaseAirWithPublicValues<BabyBear> for WhirFoldAir {}
impl PartitionedBaseAir<BabyBear> for WhirFoldAir {}
impl BaseAir<BabyBear> for WhirFoldAir {
    fn width(&self) -> usize {
        self.cols().width()
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

/// `w^e` for the generator `w` of the order-`2^k` subgroup.
fn coset_twiddle(k: usize, e: usize) -> BabyBear {
    use openvm_stark_backend::p3_field::TwoAdicField;
    BabyBear::two_adic_generator(k).exp_u64(e as u64)
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for WhirFoldAir {
    fn eval(&self, builder: &mut AB) {
        let (k, c) = (self.k, self.cols());
        let prep = builder.preprocessed();
        let pl = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let lr = main.row_slice(0).unwrap();
        let local: &[AB::Var] = &lr;
        let active = p[PF_ACTIVE].clone();

        // x^(2^j).
        for j in 0..k {
            let x: AB::Expr = local[c.x_pow(j)].into();
            builder.assert_zero(x.clone() * x - local[c.x_pow(j + 1)].into());
        }
        // The fold levels.
        for j in 0..k {
            let alpha: Ext<AB::Expr> = ef10::read(local, c.alpha(j));
            let half = 1usize << (k - j - 1);
            for i in 0..half {
                let (lo, hi): (Ext<AB::Expr>, Ext<AB::Expr>) = if j == 0 {
                    (ef10::read(local, c.value(i)), ef10::read(local, c.value(i + half)))
                } else {
                    (ef10::read(local, c.out(j - 1, i)), ef10::read(local, c.out(j - 1, i + half)))
                };
                let out: Ext<AB::Expr> = ef10::read(local, c.out(j, i));
                let t: AB::Expr = local[c.x_pow(j)].into() * AB::Expr::from(coset_twiddle(k, i << j));
                let lhs = ef10::scale(&ef10::sub(&out, &lo), &t.double());
                let rhs = ef10::mul(&ef10::sub(&alpha, &ef10::from_base(t)), &ef10::sub(&lo, &hi));
                ef10::assert_eq(builder, &lhs, &rhs);
            }
        }

        for j in 0..k {
            for i in 0..D {
                let at = p[PF_T_ALPHA + j].clone() + AB::Expr::from_usize(i);
                builder.push_interaction(self.transcript_bus, [at, local[c.alpha(j) + i].into()], active.clone(), 1);
            }
        }
        let id = [p[PF_ROUND].clone(), p[PF_QUERY].clone()];
        let mut query = id.to_vec();
        query.push(local[c.x_pow(0)].into());
        builder.push_interaction(self.query_bus, query, -active.clone(), 1);
        for j in 0..1usize << k {
            let mut value = vec![id[0].clone() + AB::Expr::from_usize(self.value_round), id[1].clone()];
            value.push(AB::Expr::from_usize(j));
            value.extend((0..D).map(|i| local[c.value(j) + i].into()));
            builder.push_interaction(self.value_bus, value, -active.clone(), 1);
        }
        let mut fold = id.to_vec();
        fold.push(local[c.x_pow(k)].into());
        fold.extend((0..D).map(|i| local[c.out(k - 1, 0) + i].into()));
        builder.push_interaction(self.fold_bus, fold, active, 1);
    }
}

/// Main trace of [`WhirFoldAir`] for the queries of all rounds (in round, then query order), and
/// the folded value of every query.
pub fn fold_trace(layout: &WhirLayout, witness: &WhirWitness) -> (RowMajorMatrix<BabyBear>, Vec<Ef10>) {
    let k = layout.k_whir;
    let c = FoldCols { k };
    let width = c.width();
    let total: usize = witness.rounds.iter().map(|r| r.queries.len()).sum();
    let rows = total.next_power_of_two();
    let mut values = vec![BabyBear::ZERO; rows * width];
    let mut ys = Vec::with_capacity(total);
    let inv2 = BabyBear::TWO.inverse();
    let mut r = 0;
    for round in &witness.rounds {
        for query in &round.queries {
            let row = &mut values[r * width..(r + 1) * width];
            let mut x = query.zi_root;
            for j in 0..=k {
                row[c.x_pow(j)] = x;
                x = x.square();
            }
            for (j, alpha) in round.alphas.iter().enumerate() {
                row[c.alpha(j)..c.alpha(j) + D].copy_from_slice(&coeffs(*alpha));
            }
            let mut level: Vec<Ef10> = query.values.clone();
            for (j, v) in level.iter().enumerate() {
                row[c.value(j)..c.value(j) + D].copy_from_slice(&coeffs(*v));
            }
            for (j, &alpha) in round.alphas.iter().enumerate() {
                let half = level.len() / 2;
                let next: Vec<Ef10> = (0..half)
                    .map(|i| {
                        let t = coset_twiddle(k, i << j) * row[c.x_pow(j)];
                        level[i] + (alpha - t) * (level[i] - level[i + half]) * (t.inverse() * inv2)
                    })
                    .collect();
                for (i, v) in next.iter().enumerate() {
                    row[c.out(j, i)..c.out(j, i) + D].copy_from_slice(&coeffs(*v));
                }
                level = next;
            }
            ys.push(level[0]);
            r += 1;
        }
    }
    (RowMajorMatrix::new(values, width), ys)
}

// ---------------------------------------------------------------------------------------------
// Query indices.
// ---------------------------------------------------------------------------------------------

/// Bits of a canonical BabyBear element.
pub const FIELD_BITS: usize = 31;
/// `p - 1 = 2^31 - 2^27`: the four top bits set, the low 27 clear. Query indices use at most the
/// low 27 bits (the two-adicity of the field).
pub const LOW_BITS: usize = 27;

pub const QI_SAMPLE: usize = 0;
pub const QI_BITS: usize = 1;
/// `b27 b28`, `b29 b30` and their product (all four top bits set).
pub const QI_TOP: usize = QI_BITS + FIELD_BITS;
/// `acc_i = omega^(index mod 2^(i+1))`.
pub const QI_ACC: usize = QI_TOP + 3;
pub const QI_INDEX: usize = QI_ACC + LOW_BITS;
/// Main width of [`WhirQueryAir`].
pub const QUERY_WIDTH: usize = QI_INDEX + 1;

const PQ_ACTIVE: usize = 0;
const PQ_ROUND: usize = 1;
const PQ_QUERY: usize = 2;
const PQ_T: usize = 3;
/// Lookups of `(round, query, index)` on the index bus (one per Merkle tree of the round).
const PQ_TREES: usize = 4;
/// Bit `i` belongs to the index.
const PQ_USE: usize = 5;
/// `use_i (omega^(2^i) - 1)` for the generator `omega` of the round's domain.
const PQ_UW: usize = PQ_USE + LOW_BITS;
/// Preprocessed width of [`WhirQueryAir`].
pub const QUERY_PREP_WIDTH: usize = PQ_UW + LOW_BITS;

/// The query indices of all WHIR rounds (the native `sample_bits` and `omega^index`), one row per
/// query.
///
/// The sampled field element `s` is decomposed into its 31 canonical bits: `s = sum b_i 2^i`
/// with the top four bits all set only if the low 27 are clear (`s <= p - 1`), so the
/// decomposition is unique. The query index is the low `query_bits` bits, and the query's coset
/// starts at `x = omega^index`, computed bit by bit.
///
/// Buses:
/// * transcript bus: looks up the sample `(position, s)`;
/// * query bus: sends `(round, query, x)` to the fold AIR;
/// * index bus: offers `(round, query, index)` to the Merkle path binding, `trees` lookups.
pub struct WhirQueryAir {
    transcript_bus: BusIndex,
    query_bus: BusIndex,
    index_bus: BusIndex,
    prep: RowMajorMatrix<BabyBear>,
}

impl WhirQueryAir {
    /// * `log_domain`: `log2` of the initial Reed-Solomon domain (`l_skip + n_stack + log_blowup`).
    /// * `trees[r]`: Merkle trees opened by a query of round `r`.
    pub fn new(
        transcript_bus: BusIndex,
        query_bus: BusIndex,
        index_bus: BusIndex,
        layout: &WhirLayout,
        whir_start: usize,
        log_domain: usize,
        trees: &[usize],
    ) -> Self {
        use openvm_stark_backend::p3_field::TwoAdicField;
        assert_eq!(trees.len(), layout.rounds.len());
        let total: usize = layout.rounds.iter().map(|r| r.num_queries).sum();
        let rows = total.next_power_of_two();
        let mut prep = vec![BabyBear::ZERO; rows * QUERY_PREP_WIDTH];
        let mut row = 0;
        for (r, round) in layout.rounds.iter().enumerate() {
            assert!(round.query_bits <= LOW_BITS);
            assert_eq!(round.query_bits + layout.k_whir + r, log_domain, "query bits of round {r}");
            for q in 0..round.num_queries {
                let p = &mut prep[row * QUERY_PREP_WIDTH..(row + 1) * QUERY_PREP_WIDTH];
                p[PQ_ACTIVE] = BabyBear::ONE;
                p[PQ_ROUND] = BabyBear::from_usize(r);
                p[PQ_QUERY] = BabyBear::from_usize(q);
                p[PQ_T] = BabyBear::from_usize(whir_start + round.queries + q);
                p[PQ_TREES] = BabyBear::from_usize(trees[r]);
                for i in 0..round.query_bits {
                    p[PQ_USE + i] = BabyBear::ONE;
                    // omega^(2^i) generates the subgroup of order 2^(log_domain - r - i).
                    p[PQ_UW + i] = BabyBear::two_adic_generator(log_domain - r - i) - BabyBear::ONE;
                }
                row += 1;
            }
        }
        Self { transcript_bus, query_bus, index_bus, prep: RowMajorMatrix::new(prep, QUERY_PREP_WIDTH) }
    }
}

impl BaseAirWithPublicValues<BabyBear> for WhirQueryAir {}
impl PartitionedBaseAir<BabyBear> for WhirQueryAir {}
impl BaseAir<BabyBear> for WhirQueryAir {
    fn width(&self) -> usize {
        QUERY_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for WhirQueryAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let pl = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let lr = main.row_slice(0).unwrap();
        let local: &[AB::Var] = &lr;
        let bit = |i: usize| -> AB::Expr { local[QI_BITS + i].into() };

        // The canonical bit decomposition of the sample.
        let mut sum = AB::Expr::ZERO;
        for i in 0..FIELD_BITS {
            builder.assert_zero(bit(i) * (bit(i) - AB::Expr::ONE));
            sum += bit(i) * AB::Expr::from_u32(1 << i);
        }
        builder.assert_zero(sum - local[QI_SAMPLE].into());
        builder.assert_zero(bit(27) * bit(28) - local[QI_TOP].into());
        builder.assert_zero(bit(29) * bit(30) - local[QI_TOP + 1].into());
        builder.assert_zero(local[QI_TOP].into() * local[QI_TOP + 1].into() - local[QI_TOP + 2].into());
        for i in 0..LOW_BITS {
            builder.assert_zero(local[QI_TOP + 2].into() * bit(i));
        }
        // The index and omega^index.
        let mut index = AB::Expr::ZERO;
        let mut acc = AB::Expr::ONE;
        for i in 0..LOW_BITS {
            index += p[PQ_USE + i].clone() * bit(i) * AB::Expr::from_u32(1 << i);
            let next = acc * (AB::Expr::ONE + bit(i) * p[PQ_UW + i].clone());
            builder.assert_zero(next - local[QI_ACC + i].into());
            acc = local[QI_ACC + i].into();
        }
        builder.assert_zero(index - local[QI_INDEX].into());

        let active = p[PQ_ACTIVE].clone();
        builder.push_interaction(self.transcript_bus, [p[PQ_T].clone(), local[QI_SAMPLE].into()], active.clone(), 1);
        let id = [p[PQ_ROUND].clone(), p[PQ_QUERY].clone()];
        let mut query = id.to_vec();
        query.push(local[QI_ACC + LOW_BITS - 1].into());
        builder.push_interaction(self.query_bus, query, active, 1);
        let mut index_msg = id.to_vec();
        index_msg.push(local[QI_INDEX].into());
        builder.push_interaction(self.index_bus, index_msg, -p[PQ_TREES].clone(), 0);
    }
}

/// Main trace of [`WhirQueryAir`]: `samples[r][q]` is the transcript value of query `q` of round
/// `r`. Returns the trace and `(index, omega^index)` per query.
pub fn query_trace(layout: &WhirLayout, log_domain: usize, samples: &[Vec<BabyBear>]) -> (RowMajorMatrix<BabyBear>, Vec<(u64, BabyBear)>) {
    use openvm_stark_backend::p3_field::{PrimeField32, TwoAdicField};
    let total: usize = samples.iter().map(|s| s.len()).sum();
    let rows = total.next_power_of_two();
    let mut values = vec![BabyBear::ZERO; rows * QUERY_WIDTH];
    // Padding rows: the sample 0, omega^0 = 1.
    for r in 0..rows {
        for i in 0..LOW_BITS {
            values[r * QUERY_WIDTH + QI_ACC + i] = BabyBear::ONE;
        }
    }
    let mut out = Vec::with_capacity(total);
    let mut at = 0;
    for (r, (round, round_samples)) in layout.rounds.iter().zip(samples).enumerate() {
        assert_eq!(round_samples.len(), round.num_queries);
        for &s in round_samples {
            let row = &mut values[at * QUERY_WIDTH..(at + 1) * QUERY_WIDTH];
            let v = s.as_canonical_u32();
            row[QI_SAMPLE] = s;
            let b = |i: usize| (v >> i) & 1;
            for i in 0..FIELD_BITS {
                row[QI_BITS + i] = BabyBear::from_u32(b(i));
            }
            row[QI_TOP] = BabyBear::from_u32(b(27) & b(28));
            row[QI_TOP + 1] = BabyBear::from_u32(b(29) & b(30));
            row[QI_TOP + 2] = BabyBear::from_u32(b(27) & b(28) & b(29) & b(30));
            let mut acc = BabyBear::ONE;
            for i in 0..LOW_BITS {
                if i < round.query_bits && b(i) == 1 {
                    acc *= BabyBear::two_adic_generator(log_domain - r - i);
                }
                row[QI_ACC + i] = acc;
            }
            let index = (v as u64) & ((1u64 << round.query_bits) - 1);
            row[QI_INDEX] = BabyBear::from_u64(index);
            out.push((index, acc));
            at += 1;
        }
    }
    (RowMajorMatrix::new(values, QUERY_WIDTH), out)
}

// ---------------------------------------------------------------------------------------------
// Query batching.
// ---------------------------------------------------------------------------------------------

pub const BA_ACC: usize = 0;
pub const BA_GPOW: usize = D;
pub const BA_GAMMA: usize = 2 * D;
pub const BA_Y: usize = 3 * D;
pub const BA_ZI: usize = 4 * D;
/// Main width of [`WhirBatchAir`].
pub const BATCH_WIDTH: usize = 4 * D + 1;

const PB_HEAD: usize = 0;
const PB_QUERY: usize = 1;
const PB_TAIL: usize = 2;
const PB_ROUND: usize = 3;
const PB_Q: usize = 4;
/// The head row has an out-of-domain value (every round but the last).
const PB_Y0: usize = 5;
const PB_T_GAMMA: usize = 6;
const PB_T_Y0: usize = 7;
/// Preprocessed width of [`WhirBatchAir`].
pub const BATCH_PREP_WIDTH: usize = 8;

/// The claim update at the end of every WHIR round (the native
/// `claim += y0 gamma + sum_i y_i gamma^(i+2)`), as a running sum.
///
/// Rows of a round: a head row (the claim after the sumcheck rounds, the out-of-domain value
/// `y0`), one row per query (`y_i`), a tail row (the new claim). On head and query rows
/// `acc' = acc + y gpow`, `gpow' = gpow gamma`, with `gpow = gamma` on the head row.
///
/// Buses:
/// * claim bus: receives `(round, 1, claim)` on the head row (from the sumcheck AIR), sends
///   `(round + 1, 0, claim)` on the tail row (to the next round's sumcheck, or to the final check
///   after the last round);
/// * transcript bus: looks up `gamma` and `y0` on the head row;
/// * fold bus: receives `(round, query, zi, y_i[10])` from the fold AIR;
/// * final bus: sends `(round, query, zi, gamma^(i+2)[10])` to the final check.
pub struct WhirBatchAir {
    transcript_bus: BusIndex,
    claim_bus: BusIndex,
    fold_bus: BusIndex,
    final_bus: BusIndex,
    prep: RowMajorMatrix<BabyBear>,
}

/// Rows of [`WhirBatchAir`]: head, queries and tail per round.
pub fn batch_rows(layout: &WhirLayout) -> usize {
    layout.rounds.iter().map(|r| r.num_queries + 2).sum()
}

impl WhirBatchAir {
    pub fn new(
        transcript_bus: BusIndex,
        claim_bus: BusIndex,
        fold_bus: BusIndex,
        final_bus: BusIndex,
        layout: &WhirLayout,
        whir_start: usize,
    ) -> Self {
        let rows = batch_rows(layout).next_power_of_two();
        let mut prep = vec![BabyBear::ZERO; rows * BATCH_PREP_WIDTH];
        let mut row = 0;
        for (r, round) in layout.rounds.iter().enumerate() {
            for i in 0..round.num_queries + 2 {
                let p = &mut prep[row * BATCH_PREP_WIDTH..(row + 1) * BATCH_PREP_WIDTH];
                p[PB_ROUND] = BabyBear::from_usize(r);
                if i == 0 {
                    p[PB_HEAD] = BabyBear::ONE;
                    p[PB_T_GAMMA] = BabyBear::from_usize(whir_start + round.gamma);
                    if let Some((_, _, y0)) = round.commit_z0_y0 {
                        p[PB_Y0] = BabyBear::ONE;
                        p[PB_T_Y0] = BabyBear::from_usize(whir_start + y0);
                    }
                } else if i <= round.num_queries {
                    p[PB_QUERY] = BabyBear::ONE;
                    p[PB_Q] = BabyBear::from_usize(i - 1);
                } else {
                    p[PB_TAIL] = BabyBear::ONE;
                }
                row += 1;
            }
        }
        Self { transcript_bus, claim_bus, fold_bus, final_bus, prep: RowMajorMatrix::new(prep, BATCH_PREP_WIDTH) }
    }
}

impl BaseAirWithPublicValues<BabyBear> for WhirBatchAir {}
impl PartitionedBaseAir<BabyBear> for WhirBatchAir {}
impl BaseAir<BabyBear> for WhirBatchAir {
    fn width(&self) -> usize {
        BATCH_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for WhirBatchAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let pl = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let (lr, nr) = (main.row_slice(0).unwrap(), main.row_slice(1).unwrap());
        let local: &[AB::Var] = &lr;
        let next: &[AB::Var] = &nr;
        let acc: Ext<AB::Expr> = ef10::read(local, BA_ACC);
        let gpow: Ext<AB::Expr> = ef10::read(local, BA_GPOW);
        let gamma: Ext<AB::Expr> = ef10::read(local, BA_GAMMA);
        let y: Ext<AB::Expr> = ef10::read(local, BA_Y);
        let zi: AB::Expr = local[BA_ZI].clone().into();
        let (head, query, tail) = (p[PB_HEAD].clone(), p[PB_QUERY].clone(), p[PB_TAIL].clone());
        // Head and query rows step the running sum. The last row of the trace is a tail or a
        // padding row, so the wrap-around pair is excluded without a transition selector.
        let step = head.clone() + query.clone();

        ef10::assert_eq_when(builder, &head, &gpow, &gamma);
        // The last round has no out-of-domain term.
        let no_y0 = head.clone() - p[PB_Y0].clone();
        for k in 0..D {
            builder.assert_zero(no_y0.clone() * y[k].clone());
        }
        ef10::assert_eq_when(builder, &step, &ef10::read(next, BA_ACC), &ef10::add(&acc, &ef10::mul(&y, &gpow)));
        ef10::assert_eq_when(builder, &step, &ef10::read(next, BA_GPOW), &ef10::mul(&gpow, &gamma));
        ef10::assert_eq_when(builder, &step, &ef10::read(next, BA_GAMMA), &gamma);

        let round = p[PB_ROUND].clone();
        let mut claim_in: Vec<AB::Expr> = vec![round.clone(), AB::Expr::ONE];
        claim_in.extend(acc.iter().cloned());
        builder.push_interaction(self.claim_bus, claim_in, -head.clone(), 1);
        let mut claim_out: Vec<AB::Expr> = vec![round.clone() + AB::Expr::ONE, AB::Expr::ZERO];
        claim_out.extend(acc.iter().cloned());
        builder.push_interaction(self.claim_bus, claim_out, tail, 1);
        for k in 0..D {
            let at = AB::Expr::from_usize(k);
            builder.push_interaction(self.transcript_bus, [p[PB_T_GAMMA].clone() + at.clone(), gamma[k].clone()], head.clone(), 1);
            builder.push_interaction(self.transcript_bus, [p[PB_T_Y0].clone() + at, y[k].clone()], p[PB_Y0].clone(), 1);
        }
        let id = [round, p[PB_Q].clone(), zi];
        let mut folded = id.to_vec();
        folded.extend(y.iter().cloned());
        builder.push_interaction(self.fold_bus, folded, -query.clone(), 1);
        let mut weight = id.to_vec();
        weight.extend(gpow.iter().cloned());
        builder.push_interaction(self.final_bus, weight, query, 1);
    }
}

/// Main trace of [`WhirBatchAir`] and the claim after every round.
pub fn batch_trace(layout: &WhirLayout, witness: &WhirWitness) -> (RowMajorMatrix<BabyBear>, Vec<Ef10>) {
    let rows = batch_rows(layout).next_power_of_two();
    let mut values = vec![BabyBear::ZERO; rows * BATCH_WIDTH];
    let mut claims = Vec::with_capacity(witness.rounds.len());
    let mut at = 0;
    let mut put = |at: &mut usize, acc: Ef10, gpow: Ef10, gamma: Ef10, y: Ef10, zi: BabyBear| {
        let row = &mut values[*at * BATCH_WIDTH..(*at + 1) * BATCH_WIDTH];
        row[BA_ACC..BA_ACC + D].copy_from_slice(&coeffs(acc));
        row[BA_GPOW..BA_GPOW + D].copy_from_slice(&coeffs(gpow));
        row[BA_GAMMA..BA_GAMMA + D].copy_from_slice(&coeffs(gamma));
        row[BA_Y..BA_Y + D].copy_from_slice(&coeffs(y));
        row[BA_ZI] = zi;
        *at += 1;
    };
    for round in &witness.rounds {
        let gamma = round.gamma;
        let mut acc = round.claim_after_sumcheck;
        let mut gpow = gamma;
        let y0 = round.z0_y0.map_or(Ef10::ZERO, |(_, y0)| y0);
        put(&mut at, acc, gpow, gamma, y0, BabyBear::ZERO);
        acc += y0 * gpow;
        gpow *= gamma;
        for q in &round.queries {
            put(&mut at, acc, gpow, gamma, q.yi, q.zi);
            acc += q.yi * gpow;
            gpow *= gamma;
        }
        put(&mut at, acc, gpow, gamma, Ef10::ZERO, BabyBear::ZERO);
        claims.push(acc);
    }
    (RowMajorMatrix::new(values, BATCH_WIDTH), claims)
}

// ---------------------------------------------------------------------------------------------
// The initial round: the first claim and the batched coset values.
// ---------------------------------------------------------------------------------------------

pub const IN_ACC: usize = 0;
pub const IN_MUPOW: usize = D;
pub const IN_MU: usize = 2 * D;
/// The stacking opening (10 columns) in [`WhirInitialClaimAir`].
pub const IN_X: usize = 3 * D;
/// Main width of [`WhirInitialClaimAir`].
pub const INITIAL_CLAIM_WIDTH: usize = 4 * D;

const PI_FIRST: usize = 0;
const PI_STEP: usize = 1;
const PI_TAIL: usize = 2;
const PI_T_MU: usize = 3;
const PI_T_OPENING: usize = 4;
/// Preprocessed width of [`WhirInitialClaimAir`].
pub const INITIAL_CLAIM_PREP_WIDTH: usize = 5;

/// The claim entering WHIR: `sum_c mu^c opening_c` over the stacking openings of all commitments
/// (in commitment, then column order), as a running sum; one row per opening and a tail row.
///
/// The stacking openings are the last values the stacked reduction observes, so their transcript
/// positions end where WHIR starts.
///
/// Buses: transcript bus (looks up `mu` on the first row and every opening); claim bus (sends
/// `(0, 0, claim)` on the tail row to the first sumcheck round).
pub struct WhirInitialClaimAir {
    transcript_bus: BusIndex,
    claim_bus: BusIndex,
    prep: RowMajorMatrix<BabyBear>,
}

impl WhirInitialClaimAir {
    /// `total_width`: stacked columns of all commitments (`stacking_openings` flattened).
    pub fn new(transcript_bus: BusIndex, claim_bus: BusIndex, layout: &WhirLayout, whir_start: usize, total_width: usize) -> Self {
        let rows = (total_width + 1).next_power_of_two();
        assert!(whir_start >= total_width * D, "the stacking openings precede WHIR in the transcript");
        let mut prep = vec![BabyBear::ZERO; rows * INITIAL_CLAIM_PREP_WIDTH];
        for c in 0..=total_width {
            let p = &mut prep[c * INITIAL_CLAIM_PREP_WIDTH..(c + 1) * INITIAL_CLAIM_PREP_WIDTH];
            p[PI_FIRST] = BabyBear::from_bool(c == 0);
            p[PI_T_MU] = BabyBear::from_usize(whir_start + layout.mu);
            if c < total_width {
                p[PI_STEP] = BabyBear::ONE;
                p[PI_T_OPENING] = BabyBear::from_usize(whir_start - (total_width - c) * D);
            } else {
                p[PI_TAIL] = BabyBear::ONE;
            }
        }
        Self { transcript_bus, claim_bus, prep: RowMajorMatrix::new(prep, INITIAL_CLAIM_PREP_WIDTH) }
    }
}

impl BaseAirWithPublicValues<BabyBear> for WhirInitialClaimAir {}
impl PartitionedBaseAir<BabyBear> for WhirInitialClaimAir {}
impl BaseAir<BabyBear> for WhirInitialClaimAir {
    fn width(&self) -> usize {
        INITIAL_CLAIM_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for WhirInitialClaimAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let pl = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let (lr, nr) = (main.row_slice(0).unwrap(), main.row_slice(1).unwrap());
        let local: &[AB::Var] = &lr;
        let next: &[AB::Var] = &nr;
        let acc: Ext<AB::Expr> = ef10::read(local, IN_ACC);
        let mupow: Ext<AB::Expr> = ef10::read(local, IN_MUPOW);
        let mu: Ext<AB::Expr> = ef10::read(local, IN_MU);
        let opening: Ext<AB::Expr> = ef10::read(local, IN_X);
        let (first, step, tail) = (p[PI_FIRST].clone(), p[PI_STEP].clone(), p[PI_TAIL].clone());

        ef10::assert_eq_when(builder, &first, &mupow, &ef10::one());
        ef10::assert_eq_when(builder, &first, &acc, &ef10::from_base(AB::Expr::ZERO));
        // The tail follows the last opening, so no transition selector is needed.
        ef10::assert_eq_when(builder, &step, &ef10::read(next, IN_ACC), &ef10::add(&acc, &ef10::mul(&mupow, &opening)));
        ef10::assert_eq_when(builder, &step, &ef10::read(next, IN_MUPOW), &ef10::mul(&mupow, &mu));
        ef10::assert_eq_when(builder, &step, &ef10::read(next, IN_MU), &mu);

        for k in 0..D {
            let at = AB::Expr::from_usize(k);
            builder.push_interaction(self.transcript_bus, [p[PI_T_MU].clone() + at.clone(), mu[k].clone()], first.clone(), 1);
            builder.push_interaction(self.transcript_bus, [p[PI_T_OPENING].clone() + at, opening[k].clone()], step.clone(), 1);
        }
        let mut claim: Vec<AB::Expr> = vec![AB::Expr::ZERO, AB::Expr::ZERO];
        claim.extend(acc.iter().cloned());
        builder.push_interaction(self.claim_bus, claim, tail, 1);
    }
}

/// Main trace of [`WhirInitialClaimAir`] and the claim.
pub fn initial_claim_trace(mu: Ef10, openings: &[Ef10]) -> (RowMajorMatrix<BabyBear>, Ef10) {
    let rows = (openings.len() + 1).next_power_of_two();
    let mut values = vec![BabyBear::ZERO; rows * INITIAL_CLAIM_WIDTH];
    let (mut acc, mut mupow) = (Ef10::ZERO, Ef10::ONE);
    for c in 0..=openings.len() {
        let row = &mut values[c * INITIAL_CLAIM_WIDTH..(c + 1) * INITIAL_CLAIM_WIDTH];
        row[IN_ACC..IN_ACC + D].copy_from_slice(&coeffs(acc));
        row[IN_MUPOW..IN_MUPOW + D].copy_from_slice(&coeffs(mupow));
        row[IN_MU..IN_MU + D].copy_from_slice(&coeffs(mu));
        if let Some(&o) = openings.get(c) {
            row[IN_X..IN_X + D].copy_from_slice(&coeffs(o));
            acc += mupow * o;
            mupow *= mu;
        }
    }
    (RowMajorMatrix::new(values, INITIAL_CLAIM_WIDTH), acc)
}

/// Opened cells per row of [`WhirInitialBatchAir`]: the Horner step of a row has degree
/// `BATCH_CELLS + 1` in the witness and is gated by one preprocessed selector.
pub const BATCH_CELLS: usize = crate::MAX_CONSTRAINT_DEGREE - 2;

/// Main columns of [`WhirInitialBatchAir`]: `acc[10]`, `mu[10]`, then the cells of the row.
pub const NB_ACC: usize = 0;
pub const NB_MU: usize = D;
pub const NB_X: usize = 2 * D;
/// Main width of [`WhirInitialBatchAir`].
pub const INITIAL_BATCH_WIDTH: usize = 2 * D + BATCH_CELLS;

const PN_FIRST: usize = 0;
/// First row of a `(query, coset element)` block.
const PN_START: usize = 1;
const PN_STEP: usize = 2;
const PN_TAIL: usize = 3;
const PN_QUERY: usize = 4;
const PN_J: usize = 5;
const PN_T_MU: usize = 6;
/// Per cell of the row: the cell is an opened cell (the leading cells of a block's first row
/// may be padding).
const PN_ACTIVE: usize = 7;
const PN_TREE: usize = PN_ACTIVE + BATCH_CELLS;
/// Position of the cell in the coset of its tree: `j * width + column`.
const PN_POS: usize = PN_TREE + BATCH_CELLS;
/// Preprocessed width of [`WhirInitialBatchAir`].
pub const INITIAL_BATCH_PREP_WIDTH: usize = PN_POS + BATCH_CELLS;

/// The coset values of the initial round: for every query `q` and coset element `j`,
/// `v_j = sum_c mu^c row_j[c]` over the opened rows of all commitments (in commitment, then
/// column order). One block per `(q, j)`: the cells from the last to the first,
/// [`BATCH_CELLS`] per row with `acc' = (..((acc mu + x_0) mu + x_1)..) mu + x_last` (padding in
/// front of the last cell is zero and leaves the sum unchanged), then a tail row with
/// `acc = v_j`.
///
/// Buses:
/// * transcript bus: looks up `mu` on the first row (then carried down the trace);
/// * cell bus: receives `(query, tree, j * width + column, cell)` from the leaf hashing of the
///   opened rows (the third field is the cell's position in the opened coset);
/// * value bus: sends `(0, query, j, v_j[10])` to the fold AIR.
pub struct WhirInitialBatchAir {
    transcript_bus: BusIndex,
    cell_bus: BusIndex,
    value_bus: BusIndex,
    /// The round number of the initial round on the value bus (0 unless the bus is shared).
    value_round: usize,
    prep: RowMajorMatrix<BabyBear>,
}

/// Rows of one `(query, coset element)` block for `cells` opened cells.
fn batch_block_rows(cells: usize) -> usize {
    cells.div_ceil(BATCH_CELLS) + 1
}

/// Rows of [`WhirInitialBatchAir`].
pub fn initial_batch_rows(layout: &WhirLayout, widths: &[usize]) -> usize {
    layout.rounds[0].num_queries * (1 << layout.k_whir) * batch_block_rows(widths.iter().sum())
}

/// The cells of a block in row order: `None` for the leading padding, then the opened cells
/// from the last to the first as `(tree, column)`.
fn batch_block_cells(widths: &[usize]) -> Vec<Option<(usize, usize)>> {
    let total: usize = widths.iter().sum();
    let mut cells: Vec<Option<(usize, usize)>> = vec![None; total.next_multiple_of(BATCH_CELLS) - total];
    cells.extend(widths.iter().enumerate().flat_map(|(tree, &w)| (0..w).map(move |c| Some((tree, c)))).rev());
    cells
}

impl WhirInitialBatchAir {
    /// `widths[tree]`: stacked columns of commitment `tree`.
    pub fn new(
        transcript_bus: BusIndex,
        cell_bus: BusIndex,
        value_bus: BusIndex,
        layout: &WhirLayout,
        whir_start: usize,
        widths: &[usize],
    ) -> Self {
        let rows = initial_batch_rows(layout, widths).next_power_of_two();
        let mut prep = vec![BabyBear::ZERO; rows * INITIAL_BATCH_PREP_WIDTH];
        let cells = batch_block_cells(widths);
        let mut row = 0;
        for q in 0..layout.rounds[0].num_queries {
            for j in 0..1usize << layout.k_whir {
                for (i, chunk) in cells.chunks(BATCH_CELLS).map(Some).chain([None]).enumerate() {
                    let p = &mut prep[row * INITIAL_BATCH_PREP_WIDTH..(row + 1) * INITIAL_BATCH_PREP_WIDTH];
                    p[PN_FIRST] = BabyBear::from_bool(row == 0);
                    p[PN_START] = BabyBear::from_bool(i == 0);
                    p[PN_QUERY] = BabyBear::from_usize(q);
                    p[PN_J] = BabyBear::from_usize(j);
                    p[PN_T_MU] = BabyBear::from_usize(whir_start + layout.mu);
                    match chunk {
                        Some(chunk) => {
                            p[PN_STEP] = BabyBear::ONE;
                            for (s, cell) in chunk.iter().enumerate() {
                                if let Some((tree, c)) = *cell {
                                    p[PN_ACTIVE + s] = BabyBear::ONE;
                                    p[PN_TREE + s] = BabyBear::from_usize(tree);
                                    p[PN_POS + s] = BabyBear::from_usize(j * widths[tree] + c);
                                }
                            }
                        }
                        None => p[PN_TAIL] = BabyBear::ONE,
                    }
                    row += 1;
                }
            }
        }
        Self { transcript_bus, cell_bus, value_bus, value_round: 0, prep: RowMajorMatrix::new(prep, INITIAL_BATCH_PREP_WIDTH) }
    }

    /// The same AIR for a circuit whose trees start at `tree` on the cell bus and whose rounds
    /// start at `round` on the value bus (see [`crate::whir_hash::HashBase`]).
    pub fn with_base(mut self, tree: usize, round: usize) -> Self {
        self.value_round = round;
        for row in self.prep.values.chunks_mut(INITIAL_BATCH_PREP_WIDTH) {
            for s in 0..BATCH_CELLS {
                if row[PN_ACTIVE + s] == BabyBear::ONE {
                    row[PN_TREE + s] += BabyBear::from_usize(tree);
                }
            }
        }
        self
    }
}

impl BaseAirWithPublicValues<BabyBear> for WhirInitialBatchAir {}
impl PartitionedBaseAir<BabyBear> for WhirInitialBatchAir {}
impl BaseAir<BabyBear> for WhirInitialBatchAir {
    fn width(&self) -> usize {
        INITIAL_BATCH_WIDTH
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<BabyBear>> {
        Some(self.prep.clone())
    }
}

impl<AB: InteractionBuilder<F = BabyBear> + PairBuilder> Air<AB> for WhirInitialBatchAir {
    fn eval(&self, builder: &mut AB) {
        let prep = builder.preprocessed();
        let pl = prep.row_slice(0).unwrap();
        let p: Vec<AB::Expr> = pl.iter().map(|&x| x.into()).collect();
        let main = builder.main();
        let (lr, nr) = (main.row_slice(0).unwrap(), main.row_slice(1).unwrap());
        let local: &[AB::Var] = &lr;
        let next: &[AB::Var] = &nr;
        let acc: Ext<AB::Expr> = ef10::read(local, NB_ACC);
        let mu: Ext<AB::Expr> = ef10::read(local, NB_MU);
        let (start, step, tail) = (p[PN_START].clone(), p[PN_STEP].clone(), p[PN_TAIL].clone());

        ef10::assert_eq_when(builder, &start, &acc, &ef10::from_base(AB::Expr::ZERO));
        // The Horner steps of the row; a cell that is not an opened cell is zero.
        let mut stepped = acc.clone();
        for s in 0..BATCH_CELLS {
            let x: AB::Expr = local[NB_X + s].clone().into();
            builder.assert_zero((step.clone() - p[PN_ACTIVE + s].clone()) * x.clone());
            stepped = ef10::add(&ef10::mul(&stepped, &mu), &ef10::from_base(x));
        }
        ef10::assert_eq_when(builder, &step, &ef10::read(next, NB_ACC), &stepped);
        // `mu` is the same on every row (padding included); the first row binds it.
        let next_mu: Ext<AB::Expr> = ef10::read(next, NB_MU);
        for k in 0..D {
            builder.when_transition().assert_zero(next_mu[k].clone() - mu[k].clone());
        }
        for k in 0..D {
            let at = p[PN_T_MU].clone() + AB::Expr::from_usize(k);
            builder.push_interaction(self.transcript_bus, [at, mu[k].clone()], p[PN_FIRST].clone(), 1);
        }
        for s in 0..BATCH_CELLS {
            let opened = vec![p[PN_QUERY].clone(), p[PN_TREE + s].clone(), p[PN_POS + s].clone(), local[NB_X + s].clone().into()];
            builder.push_interaction(self.cell_bus, opened, -p[PN_ACTIVE + s].clone(), 1);
        }
        let mut value: Vec<AB::Expr> = vec![AB::Expr::from_usize(self.value_round), p[PN_QUERY].clone(), p[PN_J].clone()];
        value.extend(acc.iter().cloned());
        builder.push_interaction(self.value_bus, value, tail, 1);
    }
}

/// Main trace of [`WhirInitialBatchAir`] and the coset values `v[q][j]`.
pub fn initial_batch_trace(layout: &WhirLayout, mu: Ef10, opened_rows: &[Vec<Vec<Vec<BabyBear>>>]) -> (RowMajorMatrix<BabyBear>, Vec<Vec<Ef10>>) {
    let widths: Vec<usize> = opened_rows.iter().map(|t| t[0][0].len()).collect();
    let rows = initial_batch_rows(layout, &widths).next_power_of_two();
    let mut values = vec![BabyBear::ZERO; rows * INITIAL_BATCH_WIDTH];
    for r in 0..rows {
        values[r * INITIAL_BATCH_WIDTH + NB_MU..r * INITIAL_BATCH_WIDTH + NB_MU + D].copy_from_slice(&coeffs(mu));
    }
    let cells = batch_block_cells(&widths);
    let mut out = Vec::with_capacity(layout.rounds[0].num_queries);
    let mut at = 0;
    for q in 0..layout.rounds[0].num_queries {
        let mut vs = Vec::with_capacity(1 << layout.k_whir);
        for j in 0..1usize << layout.k_whir {
            let mut acc = Ef10::ZERO;
            for chunk in cells.chunks(BATCH_CELLS) {
                let row = &mut values[at * INITIAL_BATCH_WIDTH..(at + 1) * INITIAL_BATCH_WIDTH];
                row[NB_ACC..NB_ACC + D].copy_from_slice(&coeffs(acc));
                for (s, cell) in chunk.iter().enumerate() {
                    let x = cell.map_or(BabyBear::ZERO, |(tree, c)| opened_rows[tree][q][j][c]);
                    row[NB_X + s] = x;
                    acc = acc * mu + x;
                }
                at += 1;
            }
            values[at * INITIAL_BATCH_WIDTH + NB_ACC..at * INITIAL_BATCH_WIDTH + NB_ACC + D].copy_from_slice(&coeffs(acc));
            at += 1;
            vs.push(acc);
        }
        out.push(vs);
    }
    (RowMajorMatrix::new(values, INITIAL_BATCH_WIDTH), out)
}
