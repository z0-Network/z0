use std::{
    iter::{self, zip},
    slice,
};

use itertools::Itertools;
use p3_field::{batch_multiplicative_inverse, Field, PrimeCharacteristicRing};
use thiserror::Error;
use tracing::{debug, instrument};

use super::ZkV;
use crate::{
    air_builders::symbolic::{symbolic_expression::SymbolicEvaluator, SymbolicConstraints},
    calculate_n_logup,
    keygen::types::MultiStarkVerifyingKey0,
    poly_common::{eval_eq_mle, eval_eq_sharp_uni, eval_eq_uni, UnivariatePoly},
    proof::{column_openings_by_rot_cols, BatchConstraintProof, GkrProof},
    verifier::{
        evaluator::VerifierConstraintEvaluator,
        fractional_sumcheck_gkr::{verify_gkr, GkrVerificationError},
    },
    FiatShamirTranscript, StarkProtocolConfig,
};

#[derive(Error, Debug, PartialEq, Eq)]
pub enum BatchConstraintError<EF: core::fmt::Debug + core::fmt::Display + PartialEq + Eq> {
    #[error("Invalid logup_pow_witness")]
    InvalidLogupPowWitness,

    #[error("GKR verification failed: {0}")]
    GkrVerificationFailed(#[from] GkrVerificationError<EF>),

    #[error("GKR numerator evaluation claim {claim} does not match")]
    GkrNumeratorMismatch { claim: EF },

    #[error("GKR denominator evaluation claim {claim} does not match")]
    GkrDenominatorMismatch { claim: EF },

    #[error(
        "`sum_claim` does not equal the sum of `s_0` at all the roots of unity: {sum_claim} != {sum_univ_domain_s_0}"
    )]
    SumClaimMismatch {
        sum_claim: EF,
        sum_univ_domain_s_0: EF,
    },

    #[error("Claims are inconsistent")]
    InconsistentClaims,

    /// z0 fork (feature `zk`): ZK-GKR or ZK-section failure.
    #[cfg(feature = "zk")]
    #[error("zk: {0}")]
    Zk(String),

    /// z0 fork: the verifier could not compute the preprocessed column openings.
    #[error("preprocessed openings: {0}")]
    Prep(String),
}

/// z0 fork: column openings of the preprocessed traces that the verifier computes itself.
/// `fill` gets the batch point `rs`, the AIR and `n` of every present trace, and the column
/// openings of the proof, and writes part 1 of every trace with a preprocessed trace. The result
/// is kept in `filled` for the stacked reduction.
pub struct PrepFill<'a, EF> {
    #[allow(clippy::type_complexity)]
    pub fill: &'a mut dyn FnMut(&[EF], &[usize], &[isize], &mut [Vec<Vec<EF>>]) -> Result<(), String>,
    pub filled: Option<Vec<Vec<Vec<EF>>>>,
}

/// `public_values` should be in vkey (air_idx) order, including non-present AIRs.
#[allow(clippy::too_many_arguments)]
#[instrument(level = "debug", skip_all)]
pub fn verify_zerocheck_and_logup<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    transcript: &mut TS,
    mvk: &MultiStarkVerifyingKey0<SC>,
    public_values: &[Vec<SC::F>],
    gkr_proof: &GkrProof<SC>,
    batch_proof: &BatchConstraintProof<SC>,
    trace_id_to_air_id: &[usize],
    n_per_trace: &[isize],
    omega_skip_pows: &[SC::F],
) -> Result<Vec<SC::EF>, BatchConstraintError<SC::EF>> {
    verify_zerocheck_and_logup_with::<SC, TS>(
        transcript, mvk, public_values, gkr_proof, batch_proof, trace_id_to_air_id,
        n_per_trace, omega_skip_pows, None, None,
    )
}

/// z0 fork: [`verify_zerocheck_and_logup`] with the optional ZK layer (feature `zk`; without the
/// feature the hook type is uninhabited data and the function is the original one).
#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(feature = "zk"), allow(unused_mut))]
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn verify_zerocheck_and_logup_with<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    transcript: &mut TS,
    mvk: &MultiStarkVerifyingKey0<SC>,
    public_values: &[Vec<SC::F>],
    gkr_proof: &GkrProof<SC>,
    batch_proof: &BatchConstraintProof<SC>,
    trace_id_to_air_id: &[usize],
    n_per_trace: &[isize],
    omega_skip_pows: &[SC::F],
    mut zk: Option<&mut ZkV<'_, SC>>,
    prep: Option<&mut PrepFill<'_, SC::EF>>,
) -> Result<Vec<SC::EF>, BatchConstraintError<SC::EF>> {
    let source = begin_logup_source::<SC, TS>(
        transcript, mvk, gkr_proof.logup_pow_witness, trace_id_to_air_id, n_per_trace,
    )?;
    let l_skip = mvk.params.l_skip;
    let alpha_logup = source.alpha_logup;
    let n_logup = source.n_logup;
    let total_interactions = source.total_interactions;
    let mut xi = Vec::new();
    let mut p_xi_claim = SC::EF::ZERO;
    let mut q_xi_claim = alpha_logup;
    // z0 fork, feature `zk`: ZK-GKR (masked layers, plan 13.6/13.10). The plain GKR fields carry
    // nothing (their lengths are checked by the proof shape; `q0_claim` must be zero so that it is
    // bound). The masked claims at `xi = (mu_x, r)` replace `p(xi), q(xi)`.
    #[cfg(feature = "zk")]
    let zk_done = if let Some(zk) = zk.as_deref_mut() {
        if gkr_proof.q0_claim != SC::EF::ZERO {
            return Err(BatchConstraintError::Zk("q0_claim must be zero".into()));
        }
        (xi, p_xi_claim, q_xi_claim) =
            zk.verify_gkr(transcript, alpha_logup).map_err(BatchConstraintError::Zk)?;
        true
    } else {
        false
    };
    #[cfg(not(feature = "zk"))]
    let zk_done = zk.is_some();
    if zk_done {
    } else if total_interactions > 0 {
        (p_xi_claim, q_xi_claim, xi) =
            verify_gkr::<SC, TS>(gkr_proof, transcript, l_skip + n_logup)?;
        debug_assert_eq!(xi.len(), l_skip + n_logup);
    } else if gkr_proof.q0_claim != SC::EF::ONE {
        return Err(GkrVerificationError::InvalidZeroRoundValue {
            actual: gkr_proof.q0_claim,
        }
        .into());
    }

    verify_source_batch_at_point::<SC, TS>(
        transcript, mvk, public_values, batch_proof, trace_id_to_air_id,
        n_per_trace, omega_skip_pows, &source, xi, [p_xi_claim, q_xi_claim], zk, prep,
    )
}

/// Original LogUp challenges and interaction geometry sampled after the original preamble.
/// Construction is crate-private and performs the genuine configured PoW witness check.
pub(crate) struct LogupSourceChallenges<EF> {
    pub(crate) alpha_logup: EF,
    pub(crate) beta_logup: EF,
    pub(crate) n_logup: usize,
    pub(crate) total_interactions: u64,
}

pub(crate) fn begin_logup_source<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    transcript: &mut TS,
    mvk: &MultiStarkVerifyingKey0<SC>,
    genuine_pow_witness: SC::F,
    trace_id_to_air_id: &[usize],
    n_per_trace: &[isize],
) -> Result<LogupSourceChallenges<SC::EF>, BatchConstraintError<SC::EF>> {
    let l_skip = mvk.params.l_skip;
    // 1. Check GKR witness
    if !transcript.check_witness(mvk.params.logup.pow_bits, genuine_pow_witness) {
        return Err(BatchConstraintError::InvalidLogupPowWitness);
    }

    // 2. Sample alpha and beta, receive xi, sample lambda
    let alpha_logup = transcript.sample_ext();
    let beta_logup = transcript.sample_ext();
    debug!(%alpha_logup, %beta_logup);
    let total_interactions = zip(trace_id_to_air_id, n_per_trace)
        .map(|(&air_idx, &n)| {
            let n_lift = n.max(0) as usize;
            let num_interactions = mvk.per_air[air_idx].symbolic_constraints.interactions.len();
            (num_interactions as u64) << (l_skip + n_lift)
        })
        .sum::<u64>();
    let n_logup: usize = calculate_n_logup(l_skip, total_interactions);
    debug!(%n_logup);

    Ok(LogupSourceChallenges { alpha_logup, beta_logup, n_logup, total_interactions })
}

/// Exact original block-equality kernel. Callers supply checked native counts/point
/// dimensions; this internal arithmetic is not authenticated source authority.
pub(crate) fn native_logup_block_weights<SC: StarkProtocolConfig>(
    l_skip: usize, n_logup: usize, n_per_trace: &[isize],
    interaction_counts: &[usize], xi: &[SC::EF],
) -> Vec<Vec<SC::EF>> {
    let mut stacked_idx = 0usize;
    n_per_trace
        .iter()
        .enumerate()
        .map(|(trace_idx, &n)| {
            let num_interactions = interaction_counts[trace_idx];
            if num_interactions == 0 {
                return vec![];
            }
            // By definition of n_logup, n_lift <= n_logup
            let n_lift = n.max(0) as usize;
            let mut b_vec = vec![SC::F::ZERO; n_logup - n_lift];
            (0..num_interactions)
                .map(|_| {
                    debug_assert!(stacked_idx < 1 << (l_skip + n_logup));
                    debug_assert!(stacked_idx.trailing_zeros() as usize >= l_skip + n_lift);
                    let mut b_int = stacked_idx >> (l_skip + n_lift);
                    for b in &mut b_vec {
                        *b = SC::F::from_bool(b_int & 1 == 1);
                        b_int >>= 1;
                    }
                    stacked_idx += 1 << (l_skip + n_lift);
                    eval_eq_mle(&xi[l_skip + n_lift..l_skip + n_logup], &b_vec)
                })
                .collect_vec()
        })
        .collect_vec()
}

/// Exact original equality/front-loading kernels. Native shape admission precedes
/// this internal arithmetic, shared with the pending mask adapter.
pub(crate) fn native_source_eq_kernels<SC: StarkProtocolConfig>(
    l_skip: usize, n_max: usize, xi: &[SC::EF], rs: &[SC::EF],
    omega_skip_pows: &[SC::F],
) -> (Vec<SC::EF>, Vec<SC::EF>) {
    let r_0 = rs[0];
    let mut eq_ns = vec![SC::EF::ONE; n_max + 1];
    let mut eq_sharp_ns = vec![SC::EF::ONE; n_max + 1];
    eq_ns[0] = eval_eq_uni(l_skip, xi[0], r_0);
    eq_sharp_ns[0] = eval_eq_sharp_uni(omega_skip_pows, &xi[..l_skip], r_0);
    debug_assert_eq!(rs.len(), n_max + 1);
    for (i, r) in rs.iter().enumerate().skip(1) {
        // xi has length l_skip + n_global >= l_skip + n_max
        let eq_mle = eval_eq_mle(&[xi[l_skip + i - 1]], slice::from_ref(r));
        eq_ns[i] = eq_ns[i - 1] * eq_mle;
        eq_sharp_ns[i] = eq_sharp_ns[i - 1] * eq_mle;
    }
    let mut r_rev_prod = rs[n_max];
    // Product with r_i's to account for \hat{f} vs \tilde{f} for different n's in front-loaded
    // batch sumcheck.
    for i in (0..n_max).rev() {
        eq_ns[i] *= r_rev_prod;
        eq_sharp_ns[i] *= r_rev_prod;
        r_rev_prod *= rs[i];
    }
    (eq_ns, eq_sharp_ns)
}

pub(crate) struct NativeLogupTraceKernel<F> {
    pub(crate) l: usize,
    pub(crate) n_lift: usize,
    pub(crate) point_power: usize,
    pub(crate) numerator_norm: F,
}

/// Original small-trace mapping: ONLY the numerator has cyclic-lift normalization.
/// Checked native geometry guarantees -l_skip<=n and safe shifts.
pub(crate) fn native_logup_trace_kernel<F: Field>(
    l_skip: usize, n: isize,
) -> NativeLogupTraceKernel<F> {
    if n.is_negative() {
        NativeLogupTraceKernel {
            l: l_skip.wrapping_add_signed(n), n_lift: 0,
            point_power: n.unsigned_abs(),
            numerator_norm: F::from_usize(1 << n.unsigned_abs()).inverse(),
        }
    } else {
        NativeLogupTraceKernel {
            l: l_skip, n_lift: n as usize, point_power: 0, numerator_norm: F::ONE,
        }
    }
}

/// Native per-AIR interaction/constraint reduction after a checked source point and claims.
/// This is an internal stage, not a public constructor for authenticated source claims.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_source_batch_at_point<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    transcript: &mut TS,
    mvk: &MultiStarkVerifyingKey0<SC>,
    public_values: &[Vec<SC::F>],
    batch_proof: &BatchConstraintProof<SC>,
    trace_id_to_air_id: &[usize],
    n_per_trace: &[isize],
    omega_skip_pows: &[SC::F],
    source: &LogupSourceChallenges<SC::EF>,
    mut xi: Vec<SC::EF>,
    claims: [SC::EF; 2],
    mut zk: Option<&mut ZkV<'_, SC>>,
    prep: Option<&mut PrepFill<'_, SC::EF>>,
) -> Result<Vec<SC::EF>, BatchConstraintError<SC::EF>> {
    let l_skip = mvk.params.l_skip;
    let alpha_logup = source.alpha_logup;
    let beta_logup = source.beta_logup;
    let n_logup = source.n_logup;
    let [mut p_xi_claim, mut q_xi_claim] = claims;
    // Proof shape asserts that numerator_term_per_air.len() == denominator_term_per_air.len() ==
    // num_traces (=: num_airs_present)
    let BatchConstraintProof {
        numerator_term_per_air,
        denominator_term_per_air,
        univariate_round_coeffs,
        sumcheck_round_polys,
        column_openings,
    } = batch_proof;

    let n_max = n_per_trace.iter().copied().max().unwrap().max(0) as usize;
    let n_global = n_max.max(n_logup);
    while xi.len() != l_skip + n_global {
        xi.push(transcript.sample_ext());
    }
    debug!(%n_max);
    debug!(?xi);

    let lambda = transcript.sample_ext();
    debug!(%lambda);

    // 3. Observe everything from numerator_per_air and denominator_per_air, compute its sum
    for (&sum_claim_p, &sum_claim_q) in zip(numerator_term_per_air, denominator_term_per_air) {
        p_xi_claim -= sum_claim_p;
        q_xi_claim -= sum_claim_q;
        transcript.observe_ext(sum_claim_p);
        transcript.observe_ext(sum_claim_q);
    }
    if p_xi_claim != SC::EF::ZERO {
        return Err(BatchConstraintError::GkrNumeratorMismatch { claim: p_xi_claim });
    }
    if q_xi_claim != alpha_logup {
        return Err(BatchConstraintError::GkrDenominatorMismatch { claim: q_xi_claim });
    }

    // 4. Sample mu, compute the mu-hash of interleave of numerator_per_air and denominator_per_air
    let mu = transcript.sample_ext();
    debug!(%mu);
    // z0 fork, feature `zk`: the batch Libra mask sum and `rho` (plan 13.10 item 4).
    #[cfg(feature = "zk")]
    let zk_rho_mask_sum = match zk.as_deref_mut() {
        Some(zk) => Some(zk.begin_batch(transcript, mu).map_err(BatchConstraintError::Zk)?),
        None => None,
    };

    let mut sum_claim = SC::EF::ZERO;
    let mut cur_mu_pow = SC::EF::ONE;
    for (&sum_claim_p, &sum_claim_q) in zip(numerator_term_per_air, denominator_term_per_air) {
        sum_claim += sum_claim_p * cur_mu_pow;
        cur_mu_pow *= mu;
        sum_claim += sum_claim_q * cur_mu_pow;
        cur_mu_pow *= mu;
    }
    #[cfg(feature = "zk")]
    if let Some(v) = zk_rho_mask_sum {
        sum_claim += v;
    }

    // 5. Univariate sumcheck round
    for &coeff in univariate_round_coeffs {
        transcript.observe_ext(coeff);
    }

    let s_deg = mvk.params.max_constraint_degree + 1;
    let r_0 = transcript.sample_ext();
    debug!(round = 0, r_round = %r_0);
    #[cfg(not(feature = "zk"))]
    assert_eq!(
        univariate_round_coeffs.len(),
        (mvk.max_constraint_degree() + 1) * ((1 << l_skip) - 1) + 1
    );
    let s_0 = UnivariatePoly::new(univariate_round_coeffs.clone());
    let sum_univ_domain_s_0 = s_0
        .coeffs()
        .iter()
        .step_by(1 << l_skip)
        .copied()
        .sum::<SC::EF>()
        * SC::EF::from_usize(1 << l_skip);
    if sum_claim != sum_univ_domain_s_0 {
        return Err(BatchConstraintError::SumClaimMismatch {
            sum_claim,
            sum_univ_domain_s_0,
        });
    }
    let mut cur_sum = s_0.eval_at_point(r_0);
    let mut rs = vec![r_0];

    // 6. Multilinear sumcheck rounds
    #[allow(clippy::needless_range_loop)]
    for round in 0..n_max {
        debug!(sumcheck_round = round, sum_claim = %cur_sum, "batch_constraint_sumcheck");
        // Proof shape asserts that sumcheck_round_polys.len() == n_max
        let batch_s_evals = &sumcheck_round_polys[round];
        // Proof shape asserts that batch_s_evals.len() == s_deg
        for &eval in batch_s_evals.iter() {
            transcript.observe_ext(eval);
        }
        let s_1 = batch_s_evals[0];
        let s_0 = cur_sum - s_1;
        let batch_s_evals = iter::once(&s_0).chain(batch_s_evals).collect_vec();

        let mut factorials = vec![SC::F::ONE; s_deg + 1];
        for i in 1..=s_deg {
            factorials[i] = factorials[i - 1] * SC::F::from_usize(i);
        }
        let invfact = batch_multiplicative_inverse(&factorials);

        let r = transcript.sample_ext();
        let mut pref_product = vec![SC::EF::ONE; s_deg + 1];
        let mut suf_product = vec![SC::EF::ONE; s_deg + 1];
        for i in 0..s_deg {
            pref_product[i + 1] = pref_product[i] * (r - SC::EF::from_usize(i));
            suf_product[i + 1] = suf_product[i] * (SC::EF::from_usize(s_deg - i) - r);
        }
        cur_sum = (0..=s_deg)
            .map(|i| {
                *batch_s_evals[i]
                    * pref_product[i]
                    * suf_product[s_deg - i]
                    * invfact[i]
                    * invfact[s_deg - i]
            })
            .sum::<SC::EF>();

        debug!(round = round + 1, r_round = %r);
        rs.push(r);
    }

    let column_openings = match prep {
        Some(prep) => {
            let mut openings = column_openings.clone();
            (prep.fill)(&rs, trace_id_to_air_id, n_per_trace, &mut openings).map_err(BatchConstraintError::Prep)?;
            &*prep.filled.insert(openings)
        }
        None => column_openings,
    };

    // 7. Compute the same original block weights in present-trace order.
    let interaction_counts = trace_id_to_air_id.iter()
        .map(|&air_idx| mvk.per_air[air_idx].symbolic_constraints.interactions.len())
        .collect_vec();
    let eq_3b_per_trace = native_logup_block_weights::<SC>(
        l_skip, n_logup, n_per_trace, &interaction_counts, &xi,
    );

    // 8. Compute the same original equality/front-loading kernels.
    let (eq_ns, eq_sharp_ns) = native_source_eq_kernels::<SC>(
        l_skip, n_max, &xi, &rs, omega_skip_pows,
    );

    // 9. Compute the interaction/constraint evals and their hash
    let mut interactions_evals = Vec::new(); // len = 2 * num_traces
    let mut constraints_evals = Vec::new(); // len = num_traces
    // Per trace, per part, per column: (plain, rotated) claims; a rotation nothing reads is not
    // sent and is zero. Proof shape asserts the lengths.
    let claims_per_trace = column_openings
        .iter()
        .zip(trace_id_to_air_id)
        .map(|(parts, &air_idx)| {
            zip(parts, mvk.per_air[air_idx].rot_columns())
                .map(|(part, rot)| column_openings_by_rot_cols(part, &rot).expect("proof shape"))
                .collect_vec()
        })
        .collect_vec();

    // Observe common main openings first, and then preprocessed/cached
    for parts in &claims_per_trace {
        for &(claim, claim_rot) in &parts[0] {
            transcript.observe_ext(claim);
            transcript.observe_ext(claim_rot);
        }
    }

    for (trace_idx, parts) in claims_per_trace.iter().enumerate() {
        let air_idx = trace_id_to_air_id[trace_idx];
        let vk = &mvk.per_air[air_idx];
        let n = n_per_trace[trace_idx];
        let n_lift = n.max(0) as usize;

        for claims in parts.iter().skip(1) {
            for &(claim, claim_rot) in claims {
                transcript.observe_ext(claim);
                transcript.observe_ext(claim_rot);
            }
        }

        let has_preprocessed = vk.preprocessed_data.is_some();
        let common_main = parts[0].clone();
        let preprocessed = has_preprocessed.then(|| parts[1].clone());
        let cached_idx = 1 + has_preprocessed as usize;
        let mut partitioned_main: Vec<_> = parts[cached_idx..].to_vec();
        partitioned_main.push(common_main);
        let part_main_slices = partitioned_main
            .iter()
            .map(|x| x.as_slice())
            .collect::<Vec<_>>();

        // We are evaluating the lift, which is the same as evaluating the original with domain
        // D^{(2^{n})}
        let trace_kernel = native_logup_trace_kernel::<SC::F>(l_skip, n);
        let shifted_r0;
        let rs_n = if n.is_negative() {
            shifted_r0 = rs[0].exp_power_of_2(trace_kernel.point_power);
            slice::from_ref(&shifted_r0)
        } else {
            &rs[..=trace_kernel.n_lift]
        };
        let l = trace_kernel.l;
        let norm_factor = trace_kernel.numerator_norm;
        let evaluator = VerifierConstraintEvaluator::<SC::F, SC::EF>::new(
            preprocessed.as_deref(),
            &part_main_slices,
            &public_values[air_idx],
            rs_n,
            l,
        );

        let constraints = &vk.symbolic_constraints.constraints;
        let nodes = evaluator.eval_nodes(&constraints.nodes);
        let expr = zip(lambda.powers(), &constraints.constraint_idx)
            .map(|(lambda_pow, idx)| nodes[*idx] * lambda_pow)
            .sum::<SC::EF>();
        debug!(%trace_idx, %expr, %air_idx, "constraints_eval");
        let eq_xi_r = eq_ns[n_lift];
        debug!(%trace_idx, %eq_xi_r);
        constraints_evals.push(eq_xi_r * expr);

        let symbolic_constraints = SymbolicConstraints::from(&vk.symbolic_constraints);
        let interactions = &symbolic_constraints.interactions;
        let cur_interactions_evals = interactions
            .iter()
            .map(|interaction| {
                let num = evaluator.eval_expr(&interaction.count);
                let denom = interaction
                    .message
                    .iter()
                    .map(|expr| evaluator.eval_expr(expr))
                    .chain(std::iter::once(
                        SC::EF::from_u16(interaction.bus_index) + SC::EF::ONE,
                    ))
                    .zip(beta_logup.powers())
                    .fold(SC::EF::ZERO, |acc, (x, y)| acc + x * y);
                (num, denom)
            })
            .collect_vec();
        let eq_3bs = &eq_3b_per_trace[trace_idx];
        let mut num = SC::EF::ZERO;
        let mut denom = SC::EF::ZERO;
        for (&eq_3b, (n, d)) in eq_3bs.iter().zip_eq(cur_interactions_evals.iter()) {
            num += eq_3b * *n;
            denom += eq_3b * *d;
        }
        debug!(%trace_idx, %num, %denom, %air_idx, "interactions_eval");
        interactions_evals.push(num * norm_factor * eq_sharp_ns[n_lift]);
        interactions_evals.push(denom * eq_sharp_ns[n_lift]);
    }
    let evaluated_claim = interactions_evals
        .iter()
        .chain(constraints_evals.iter())
        .zip(mu.powers())
        .map(|(x, y)| *x * y)
        .sum::<SC::EF>();
    // z0 fork, feature `zk`: the final check adds `rho g*(r_0, r)`.
    #[cfg(feature = "zk")]
    let evaluated_claim = match zk.as_deref_mut() {
        Some(zk) => evaluated_claim + zk.end_batch(transcript, rs[0], &rs[1..]),
        None => evaluated_claim,
    };
    #[cfg(not(feature = "zk"))]
    let _ = &mut zk;
    if cur_sum != evaluated_claim {
        return Err(BatchConstraintError::InconsistentClaims);
    }

    Ok(rs)
}
