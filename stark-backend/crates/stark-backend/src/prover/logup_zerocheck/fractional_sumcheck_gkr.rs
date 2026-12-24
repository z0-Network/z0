use std::ops::Add;

use p3_field::{Field, PrimeCharacteristicRing};
use p3_util::log2_strict_usize;
use tracing::{debug, instrument};

#[cfg(any(not(feature = "pq128"), test))]
use crate::prover::sumcheck::sumcheck_round_poly_evals;
use crate::{
    proof::GkrLayerClaims,
    prover::{
        error::LogupZerocheckError,
        poly::evals_eq_hypercube,
        sumcheck::fold_mle_evals,
        ColMajorMatrix,
    },
    FiatShamirTranscript, StarkProtocolConfig,
};

/// Proof for fractional sumcheck protocol
pub struct FracSumcheckProof<SC: StarkProtocolConfig> {
    /// The fractional sum p_0 / q_0
    pub fractional_sum: (SC::EF, SC::EF),
    /// The claims for p_j(0, rho), p_j(1, rho), q_j(0, rho), and q_j(1, rho) for each layer j > 0.
    pub claims_per_layer: Vec<GkrLayerClaims<SC>>,
    /// Sumcheck polynomials for each layer, for each sumcheck round, given by their evaluations on
    /// {1, 2, 3}.
    pub sumcheck_polys: Vec<Vec<[SC::EF; 3]>>,
}

#[derive(Clone, Copy, Debug, Default, derive_new::new)]
#[repr(C)]
pub struct Frac<EF> {
    // PERF[jpw]: in the initial round, we can keep `p` in base field
    pub p: EF,
    pub q: EF,
}

impl<EF: Field> Add<Frac<EF>> for Frac<EF> {
    type Output = Frac<EF>;

    fn add(self, other: Frac<EF>) -> Self::Output {
        Frac {
            p: self.p * other.q + self.q * other.p,
            q: self.q * other.q,
        }
    }
}

/// Runs the fractional sumcheck protocol using GKR layered circuit.
///
/// # Arguments
/// * `transcript` - The Fiat-Shamir transcript
/// * `evals` - list of `(p, q)` pairs of fractions in projective coordinates representing
///   evaluations on the hypercube
/// * `assert_zero` - Whether to assert that the final sum is zero. If `true`, then the transcript
///   will not observe the numerator of the final sum.
///
/// # Returns
/// The fractional sumcheck proof and the final random evaluation vector.
#[instrument(level = "info", skip_all)]
pub fn fractional_sumcheck<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    transcript: &mut TS,
    evals: &[Frac<SC::EF>],
    assert_zero: bool,
) -> Result<(FracSumcheckProof<SC>, Vec<SC::EF>), LogupZerocheckError> {
    fractional_sumcheck_owned(transcript, evals.to_vec(), assert_zero)
}

/// [`fractional_sumcheck`] taking the leaves: they become the last layer of the tree without a
/// copy, and each layer is freed once its round is done. Same proof.
#[instrument(level = "info", skip_all)]
pub fn fractional_sumcheck_owned<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    transcript: &mut TS,
    evals: Vec<Frac<SC::EF>>,
    assert_zero: bool,
) -> Result<(FracSumcheckProof<SC>, Vec<SC::EF>), LogupZerocheckError> {
    if evals.is_empty() {
        return Ok((
            FracSumcheckProof {
                fractional_sum: (SC::EF::ZERO, SC::EF::ONE),
                claims_per_layer: vec![],
                sumcheck_polys: vec![],
            },
            vec![],
        ));
    }
    // total_rounds = l_skip + n_logup
    let total_rounds = log2_strict_usize(evals.len());
    // sumcheck polys for layers j=2,...,total_rounds
    let mut sumcheck_polys = Vec::with_capacity(total_rounds);

    // Layer i = 0, ..., total_rounds has 2^i nodes; the leaves are the last layer. Each node
    // depends only on its two children, so a layer is built in parallel.
    let mut layers: Vec<Vec<Frac<SC::EF>>> = vec![evals];
    for _ in 0..total_rounds {
        use p3_maybe_rayon::prelude::*;
        let hi = layers.last().unwrap();
        let lo = (0..hi.len() / 2).into_par_iter().map(|k| hi[2 * k] + hi[2 * k + 1]).collect();
        layers.push(lo);
    }
    layers.reverse();
    let frac_sum = layers[0][0];
    if assert_zero {
        if frac_sum.p != SC::EF::ZERO {
            return Err(LogupZerocheckError::NonZeroRootSum);
        }
    } else {
        transcript.observe_ext(frac_sum.p);
    }
    transcript.observe_ext(frac_sum.q);

    // Index i is for layer i+1
    let mut claims_per_layer: Vec<GkrLayerClaims<SC>> = Vec::with_capacity(total_rounds);

    // Process each GKR round
    // `j = round + 1` goes from `1, ..., total_rounds`
    //
    // Round `j = 1` is special since "sumcheck" is directly checked by verifier
    claims_per_layer.push(GkrLayerClaims::<SC> {
        p_xi_0: layers[1][0].p,
        q_xi_0: layers[1][0].q,
        p_xi_1: layers[1][1].p,
        q_xi_1: layers[1][1].q,
    });
    transcript.observe_ext(claims_per_layer[0].p_xi_0);
    transcript.observe_ext(claims_per_layer[0].q_xi_0);
    transcript.observe_ext(claims_per_layer[0].p_xi_1);
    transcript.observe_ext(claims_per_layer[0].q_xi_1);
    let mu_1 = transcript.sample_ext();
    debug!(gkr_round = 0, mu = %mu_1);
    // ξ^{(j-1)}
    let mut xi_prev = vec![mu_1];

    // GKR rounds
    for round in 1..total_rounds {
        // Number of hypercube points
        let eval_size = 1 << round;
        // We apply batch sumcheck to the polynomials
        // \eq(ξ^{(j-1)}, Y) (\hat p_j(0, Y) \hat q_j(1, Y) + \hat p_j(1, Y) \hat q_j(0, Y))
        // \eq(ξ^{(j-1)}, Y) (\hat q_j(0, Y) \hat q_j(1, Y))
        // Note: these are polynomials of degree 3 in each Y_i coordinate.

        // Sample λ_j for batching
        let lambda = transcript.sample_ext();
        debug!(gkr_round = round, %lambda);

        // Columns are p_j0, q_j0, p_j1, q_j1
        #[allow(unused_mut)]
        let mut segment = std::mem::take(&mut layers[round + 1]);
        debug_assert_eq!(segment.len(), 2 * eval_size);
        #[cfg(not(feature = "pq128"))]
        let mut pq_j_evals = {
            // PERF: use a view instead of re-allocating memory
            let mut pq_j_evals = SC::EF::zero_vec(4 * eval_size);
            for x in 0..eval_size {
                pq_j_evals[x] = segment[2 * x].p;
                pq_j_evals[eval_size + x] = segment[2 * x].q;
                pq_j_evals[2 * eval_size + x] = segment[2 * x + 1].p;
                pq_j_evals[3 * eval_size + x] = segment[2 * x + 1].q;
            }
            ColMajorMatrix::new(pq_j_evals, 4)
        };
        #[cfg(not(feature = "pq128"))]
        drop(segment);
        // z0 fork, pq128: the first sumcheck round of the layer reads the tree segment in place
        // and folds straight out of it (no full-size copy of the four columns).
        #[cfg(feature = "pq128")]
        let mut pq_j_evals = ColMajorMatrix::new(SC::EF::zero_vec(4), 4); // placeholder, replaced after round 0
        let mut eq_xis = ColMajorMatrix::new(evals_eq_hypercube(&xi_prev), 1);

        // Batch sumcheck where the round polynomials are evaluated at {1, 2, 3}
        let (round_polys_eval, rho) = {
            let n = round;
            let mut round_polys_eval = Vec::with_capacity(n);
            let mut r_vec = Vec::with_capacity(n);

            // Sumcheck rounds: apply fraction addition in projective coordinates to MLEs
            for sumcheck_round in 0..n {
                // Evaluate the univariate polynomial at {1, 2, 3}
                // :projective fraction addition is degree 2, and then another +1 for eq
                #[cfg(not(feature = "pq128"))]
                let s_evals: [SC::EF; 3] = {
                    let [s_evals] = sumcheck_round_poly_evals(
                        n - sumcheck_round,
                        3,
                        &[eq_xis.as_view(), pq_j_evals.as_view()],
                        |_x, _y, row| {
                            let eq_xi = row[0][0];
                            let &[p_j0, q_j0, p_j1, q_j1] = row[1].as_slice() else {
                                unreachable!("pq_j_evals always has 4 columns")
                            };
                            let p_prev = p_j0 * q_j1 + p_j1 * q_j0;
                            let q_prev = q_j0 * q_j1;
                            // batch using lambda
                            [eq_xi * (p_prev + lambda * q_prev)]
                        },
                    );
                    s_evals.try_into().unwrap()
                };
                #[cfg(feature = "pq128")]
                let s_evals: [SC::EF; 3] = if sumcheck_round == 0 {
                    gkr_layer_round_evals_from_tree(&eq_xis.values, &segment, lambda)
                } else {
                    gkr_layer_round_evals(&eq_xis.values, &pq_j_evals.values, lambda)
                };
                for &eval in &s_evals {
                    transcript.observe_ext(eval);
                }
                round_polys_eval.push(s_evals);

                let r_round = transcript.sample_ext();
                #[cfg(feature = "pq128")]
                if sumcheck_round == 0 {
                    pq_j_evals = fold_from_tree(&segment, r_round);
                    segment = Vec::new();
                } else {
                    pq_j_evals = fold_mle_evals(pq_j_evals, r_round);
                }
                #[cfg(not(feature = "pq128"))]
                {
                    pq_j_evals = fold_mle_evals(pq_j_evals, r_round);
                }
                eq_xis = fold_mle_evals(eq_xis, r_round);
                r_vec.push(r_round);
                debug!(gkr_round = round, %sumcheck_round, %r_round);
            }
            (round_polys_eval, r_vec)
        };
        claims_per_layer.push(GkrLayerClaims::<SC> {
            p_xi_0: pq_j_evals.column(0)[0],
            q_xi_0: pq_j_evals.column(1)[0],
            p_xi_1: pq_j_evals.column(2)[0],
            q_xi_1: pq_j_evals.column(3)[0],
        });
        transcript.observe_ext(claims_per_layer[round].p_xi_0);
        transcript.observe_ext(claims_per_layer[round].q_xi_0);
        transcript.observe_ext(claims_per_layer[round].p_xi_1);
        transcript.observe_ext(claims_per_layer[round].q_xi_1);

        // Sample μ_j for reduction to single evaluation point
        let mu = transcript.sample_ext();
        debug!(gkr_round = round, %mu);

        // Update ξ^{(j)} = (μ_j, ρ^{(j-1)})
        xi_prev = [vec![mu], rho].concat();

        sumcheck_polys.push(round_polys_eval);
    }

    Ok((
        FracSumcheckProof {
            fractional_sum: (frac_sum.p, frac_sum.q),
            claims_per_layer,
            sumcheck_polys,
        },
        xi_prev,
    ))
}

/// z0 fork, feature `pq128`: allocation-free evaluation of one GKR layer sumcheck round
/// polynomial at {1, 2, 3}. Same value as the generic `sumcheck_round_poly_evals` call (exact field
/// arithmetic, so identical proofs), but the multilinear columns are extended to x = 2, 3 by
/// additions (`t(x+1) = t(x) + (t1 - t0)`) instead of extension-field multiplications by the
/// constants 1, 2, 3, and no per-row vectors are allocated.
///
/// `eq` has height `h`, `pq` is column-major with the four columns `p_j0, q_j0, p_j1, q_j1`.
#[cfg(feature = "pq128")]
pub(crate) fn gkr_layer_round_evals<EF: Field>(eq: &[EF], pq: &[EF], lambda: EF) -> [EF; 3] {
    use p3_maybe_rayon::prelude::*;
    let h = eq.len();
    debug_assert!(h >= 2 && h.is_power_of_two());
    debug_assert_eq!(pq.len(), 4 * h);
    let (p0c, rest) = pq.split_at(h);
    let (q0c, rest) = rest.split_at(h);
    let (p1c, q1c) = rest.split_at(h);
    #[inline(always)]
    fn ext3<EF: Field>(c: &[EF], y: usize) -> [EF; 3] {
        let t1 = c[2 * y + 1];
        let d = t1 - c[2 * y];
        let t2 = t1 + d;
        [t1, t2, t2 + d]
    }
    (0..h / 2)
        .into_par_iter()
        .map(|y| {
            let (e, p0, q0, p1, q1) = (
                ext3(eq, y),
                ext3(p0c, y),
                ext3(q0c, y),
                ext3(p1c, y),
                ext3(q1c, y),
            );
            core::array::from_fn(|i| {
                e[i] * (p0[i] * q1[i] + p1[i] * q0[i] + lambda * (q0[i] * q1[i]))
            })
        })
        .reduce(
            || [EF::ZERO; 3],
            |a, b| [a[0] + b[0], a[1] + b[1], a[2] + b[2]],
        )
}

/// z0 fork, pq128: `gkr_layer_round_evals` on the virtual column-major matrix
/// `(p_j0, q_j0, p_j1, q_j1)[x] = (seg[2x].p, seg[2x].q, seg[2x+1].p, seg[2x+1].q)`.
#[cfg(feature = "pq128")]
pub(crate) fn gkr_layer_round_evals_from_tree<EF: Field>(
    eq: &[EF],
    segment: &[Frac<EF>],
    lambda: EF,
) -> [EF; 3] {
    use p3_maybe_rayon::prelude::*;
    let h = eq.len();
    debug_assert_eq!(segment.len(), 2 * h);
    #[inline(always)]
    fn ext3<EF: Field>(t0: EF, t1: EF) -> [EF; 3] {
        let d = t1 - t0;
        let t2 = t1 + d;
        [t1, t2, t2 + d]
    }
    (0..h / 2)
        .into_par_iter()
        .map(|y| {
            // rows x = 2y and x = 2y + 1 of the virtual matrix
            let (a, b) = (&segment[4 * y..4 * y + 2], &segment[4 * y + 2..4 * y + 4]);
            let e = ext3(eq[2 * y], eq[2 * y + 1]);
            let p0 = ext3(a[0].p, b[0].p);
            let q0 = ext3(a[0].q, b[0].q);
            let p1 = ext3(a[1].p, b[1].p);
            let q1 = ext3(a[1].q, b[1].q);
            core::array::from_fn(|i| {
                e[i] * (p0[i] * q1[i] + p1[i] * q0[i] + lambda * (q0[i] * q1[i]))
            })
        })
        .reduce(
            || [EF::ZERO; 3],
            |a, b| [a[0] + b[0], a[1] + b[1], a[2] + b[2]],
        )
}

/// z0 fork, pq128: `fold_mle_evals` of the virtual matrix above, height `segment.len() / 2`.
#[cfg(feature = "pq128")]
pub(crate) fn fold_from_tree<EF: Field>(segment: &[Frac<EF>], r: EF) -> ColMajorMatrix<EF> {
    use p3_maybe_rayon::prelude::*;
    let h = segment.len() / 2;
    let half = h / 2;
    let mut values = EF::zero_vec(4 * half);
    let (c0, rest) = values.split_at_mut(half);
    let (c1, rest) = rest.split_at_mut(half);
    let (c2, c3) = rest.split_at_mut(half);
    let fold = |t0: EF, t1: EF| t0 + (t1 - t0) * r;
    c0.par_iter_mut()
        .zip(c1.par_iter_mut())
        .zip(c2.par_iter_mut().zip(c3.par_iter_mut()))
        .enumerate()
        .for_each(|(y, ((v0, v1), (v2, v3)))| {
            let (a, b) = (&segment[4 * y..4 * y + 2], &segment[4 * y + 2..4 * y + 4]);
            *v0 = fold(a[0].p, b[0].p);
            *v1 = fold(a[0].q, b[0].q);
            *v2 = fold(a[1].p, b[1].p);
            *v3 = fold(a[1].q, b[1].q);
        });
    ColMajorMatrix::new(values, 4)
}

#[cfg(all(test, feature = "pq128"))]
mod z0_pq128_tests {
    use p3_baby_bear::BabyBear;
    use p3_field::{extension::BinomialExtensionField, PrimeCharacteristicRing};

    use super::*;
    use crate::prover::ColMajorMatrix;

    type EF = BinomialExtensionField<BabyBear, 4>;

    /// The specialised GKR round evaluation equals the generic sumcheck helper.
    #[test]
    fn gkr_layer_round_evals_matches_generic() {
        for log_h in 1..7 {
            let h = 1usize << log_h;
            let val = |i: usize, s: u64| EF::from_u64((i as u64 + 1) * 2654435761 % 2013265921 + s);
            let eq: Vec<EF> = (0..h).map(|i| val(i, 3)).collect();
            let pq: Vec<EF> = (0..4 * h).map(|i| val(i, 11)).collect();
            let lambda = EF::from_u64(987654321);
            let eqm = ColMajorMatrix::new(eq.clone(), 1);
            let pqm = ColMajorMatrix::new(pq.clone(), 4);
            let [generic] = sumcheck_round_poly_evals(log_h, 3, &[eqm.as_view(), pqm.as_view()], |_x, _y, row| {
                let eq_xi = row[0][0];
                let &[p_j0, q_j0, p_j1, q_j1] = row[1].as_slice() else { unreachable!() };
                [eq_xi * (p_j0 * q_j1 + p_j1 * q_j0 + lambda * (q_j0 * q_j1))]
            });
            assert_eq!(generic, gkr_layer_round_evals(&eq, &pq, lambda).to_vec(), "h = {h}");
            // Same through the in-place tree segment view, and the fold.
            let segment: Vec<Frac<EF>> = (0..2 * h)
                .map(|i| {
                    let (x, side) = (i / 2, i % 2);
                    Frac::new(pq[2 * side * h + x], pq[(2 * side + 1) * h + x])
                })
                .collect();
            assert_eq!(generic, gkr_layer_round_evals_from_tree(&eq, &segment, lambda).to_vec());
            let r = EF::from_u64(31337);
            assert_eq!(fold_from_tree(&segment, r).values, fold_mle_evals(pqm.clone(), r).values);
        }
    }
}
