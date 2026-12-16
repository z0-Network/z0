use std::iter::zip;

use itertools::Itertools;
use p3_field::{PrimeCharacteristicRing, TwoAdicField};
use thiserror::Error;
use p3_maybe_rayon::prelude::*;
use tracing::{debug, instrument};

use crate::{
    poly_common::{
        eval_eq_mle, eval_eq_prism, eval_in_uni, eval_rot_kernel_prism, horner_eval,
        interpolate_quadratic_at_012,
    },
    proof::{column_openings_by_rot_cols, StackingProof},
    prover::stacked_pcs::StackedLayout,
    FiatShamirTranscript, StarkProtocolConfig,
};

#[derive(Error, Debug, PartialEq, Eq)]
pub enum StackedReductionError<EF: core::fmt::Debug + core::fmt::Display + PartialEq + Eq> {
    #[error("s_0 does not match s_0 polynomial evaluation sum: {s_0} != {s_0_sum_eval}")]
    S0Mismatch { s_0: EF, s_0_sum_eval: EF },

    #[error("s_n(u_n) does not match claimed q(u) sum: {claim} != {final_sum}")]
    FinalSumMismatch { claim: EF, final_sum: EF },

    #[error("Keccak GKR: {0}")]
    Keccak(String),
}

/// `has_preprocessed` must be per present trace in sorted AIR order.
#[allow(clippy::too_many_arguments)]
#[instrument(level = "debug", skip_all)]
pub fn verify_stacked_reduction<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    transcript: &mut TS,
    proof: &StackingProof<SC>,
    layouts: &[StackedLayout],
    rot_per_commit: &[Vec<Vec<bool>>],
    l_skip: usize,
    n_stack: usize,
    column_openings: &Vec<Vec<Vec<SC::EF>>>,
    r: &[SC::EF],
    omega_shift_pows: &[SC::F],
) -> Result<Vec<SC::EF>, StackedReductionError<SC::EF>>
where
    SC::EF: TwoAdicField,
{
    verify_stacked_reduction_with::<SC, TS>(
        transcript,
        proof,
        layouts,
        rot_per_commit,
        l_skip,
        n_stack,
        column_openings,
        r,
        omega_shift_pows,
        None,
        None,
    )
}

/// z0 fork: [`verify_stacked_reduction`] with the optional ZK layer (feature `zk`).
#[allow(clippy::too_many_arguments)]
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn verify_stacked_reduction_with<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    transcript: &mut TS,
    proof: &StackingProof<SC>,
    layouts: &[StackedLayout],
    rot_per_commit: &[Vec<Vec<bool>>],
    l_skip: usize,
    n_stack: usize,
    column_openings: &Vec<Vec<Vec<SC::EF>>>,
    r: &[SC::EF],
    omega_shift_pows: &[SC::F],
    has_prep_per_trace: Option<&[bool]>,
    mut zk: Option<&mut super::ZkV<'_, SC>>,
) -> Result<Vec<SC::EF>, StackedReductionError<SC::EF>>
where
    SC::EF: TwoAdicField,
{
    #[cfg(not(feature = "zk"))]
    let _ = &mut zk;
    /*
     * SETUP
     *
     * We start by setting up for the rounds below. Most importantly, we need to ensure that the
     * order we process column_openings is the same as the stacked reduction prover. The prover
     * orders the claims per commit -> per column (as in layouts), but column_openings is per AIR
     * -> per part (common main, preprocessed, then cached) -> per column. Note that the verifier
     * needs to compute and pass in has_preprocessed, which is expected to be sorted in the same
     * way column_openings is (i.e. sorted by trace height).
     */

    // omega_order = 2^l_skip
    let omega_order = omega_shift_pows.len();
    let omega_order_f = SC::F::from_usize(omega_order);

    // layouts and rot_per_commit both have length equal to the number of commitments; a column
    // has a rotated claim exactly when its flag is set
    debug_assert_eq!(layouts.len(), rot_per_commit.len());
    let mut lambda_idx = 0usize;
    let lambda_indices_per_layout: Vec<Vec<(usize, bool)>> = layouts
        .iter()
        .enumerate()
        .map(|(commit_idx, layout)| {
            let rot_for_commit = &rot_per_commit[commit_idx];
            debug_assert_eq!(rot_for_commit.len(), layout.mat_starts.len());
            layout
                .sorted_cols
                .iter()
                .map(|&(mat_idx, col_idx, _slice)| {
                    lambda_idx += 1;
                    (lambda_idx - 1, rot_for_commit[mat_idx][col_idx])
                })
                .collect_vec()
        })
        .collect_vec();
    // t_claims_len = w_{\Scr T, stack} from the paper
    let t_claims_len = lambda_idx;
    let mut t_claims = Vec::with_capacity(t_claims_len);
    let claims = |cols: &[SC::EF], rot: &[bool]| column_openings_by_rot_cols(cols, rot).expect("proof shape");

    // Proof shape asserts that column_openings.len() == num_traces and each parts.len() ==
    // vk.num_parts() common main columns (commit 0)
    for (trace_idx, parts) in column_openings.iter().enumerate() {
        t_claims.extend(claims(&parts[0], &rot_per_commit[0][trace_idx]));
    }

    // preprocessed and cached columns (commits 1..)
    #[cfg(not(feature = "shared-preprocessed"))]
    {
        let _ = has_prep_per_trace;
        let mut commit_idx = 1usize;
        for parts in column_openings {
            for cols in parts.iter().skip(1) {
                t_claims.extend(claims(cols, &rot_per_commit[commit_idx][0]));
                commit_idx += 1;
            }
        }
    }
    // z0 fork, feature `shared-preprocessed` (M5): the preprocessed columns of all traces form
    // commit 1 (in trace order), then the cached commitments.
    #[cfg(feature = "shared-preprocessed")]
    {
        let no_prep = vec![false; column_openings.len()];
        let has_prep = has_prep_per_trace.unwrap_or(&no_prep);
        let mut commit_idx = 1usize;
        if has_prep.iter().any(|&b| b) {
            let mut mat = 0usize;
            for (parts, &prep) in column_openings.iter().zip(has_prep) {
                if prep {
                    t_claims.extend(claims(&parts[1], &rot_per_commit[1][mat]));
                    mat += 1;
                }
            }
            commit_idx = 2;
        }
        for (parts, &prep) in column_openings.iter().zip(has_prep) {
            for cols in parts.iter().skip(1 + usize::from(prep)) {
                t_claims.extend(claims(cols, &rot_per_commit[commit_idx][0]));
                commit_idx += 1;
            }
        }
    }

    assert_eq!(t_claims.len(), t_claims_len);
    debug!(?t_claims);

    let lambda = transcript.sample_ext();
    let lambda_sqr_powers = (lambda * lambda).powers().take(t_claims_len).collect_vec();
    // z0 fork, feature `zk`: stacked-reduction Libra mask sum and `rho` (plan 13.10 item 5).
    // z0 fork, feature `zk` (M3.5/M3.6): mask functionals, blinding offsets and the `R E` masking
    // term are proven by this sumcheck too (claim addition `sum gamma^{k+1} v_k + rho G`).
    #[cfg(feature = "zk")]
    let zk_rho_mask_sum = match zk.as_deref_mut() {
        Some(zk) => Some(zk.begin_stack(transcript, lambda, r[0], column_openings).map_err(StackedReductionError::Keccak)?),
        None => None,
    };

    /*
     * INITIAL UNIVARIATE ROUND
     *
     * In this round we compute s_0 = sum_i (t_i * lambda^i) from the column opening claims t_i
     * and compare it to the s_1 polynomial in proof. If the polynomial was correctly computed,
     * then we should have s_0 == sum_{z in D} s_1(z).
     *
     * Note that we abuse the properties of multiplicative subgroup D to speed up the computation
     * of sum_{z in D} s_1(z). Suppose s_1(x) = a_0 + a_1 * x + ... a_k * x^k. Because we have
     * omega^{|D|} == 1, sum_{z in D} s_1(z) = |D| * (a_0 + a_{|D|} + ...).
     */
    let s_0 = zip(&t_claims, &lambda_sqr_powers)
        .map(|(&t_i, &lambda_i)| (t_i.0 + t_i.1 * lambda) * lambda_i)
        .sum::<SC::EF>();
    #[cfg(feature = "zk")]
    let s_0 = s_0 + zk_rho_mask_sum.unwrap_or(SC::EF::ZERO);
    // Proof shape asserts that univariate_round_coeffs.len() == 2 * (2^l_skip - 1) + 1
    let s_0_sum_eval = proof
        .univariate_round_coeffs
        .iter()
        .step_by(omega_order)
        .copied()
        .sum::<SC::EF>()
        * omega_order_f;

    if s_0 != s_0_sum_eval {
        return Err(StackedReductionError::S0Mismatch { s_0, s_0_sum_eval });
    }

    for coeffs in &proof.univariate_round_coeffs {
        transcript.observe_ext(*coeffs);
    }

    let mut u = vec![SC::EF::ZERO; n_stack + 1];
    u[0] = transcript.sample_ext();
    debug!(round = 0, u_round = %u[0]);

    let mut s_j_0 = s_0;
    let mut claim = horner_eval(&proof.univariate_round_coeffs, u[0]);

    /*
     * SUMCHECK ROUNDS 1 TO N
     *
     * We sample size n_stack vector u using the transcript, and run the verifier sumcheck for
     * rounds 1 to n_stack. We start by evaluating the univariate round polynomial at u_0, which
     * we store as s_0(u_0). We then evaluate s_j(0) = s_{j - 1}(u_{j - 1}) - s_j(1) for each j,
     * which we then use with s_j(1) and s_j(2) to interpolate s_j(u_j).
     */

    u.iter_mut().enumerate().skip(1).for_each(|(j, u_j)| {
        let s_j_1 = proof.sumcheck_round_polys[j - 1][0];
        let s_j_2 = proof.sumcheck_round_polys[j - 1][1];
        transcript.observe_ext(s_j_1);
        transcript.observe_ext(s_j_2);
        *u_j = transcript.sample_ext();
        s_j_0 = claim - s_j_1;
        claim = interpolate_quadratic_at_012(&[s_j_0, s_j_1, s_j_2], *u_j);
        debug!(round = %j, sum_claim = %claim);
    });

    /*
     * FINAL VERIFICATION
     *
     * Finally, to verify that the claims about t_i(r) were properly reduced we assert that the
     * final s_{n_stack}(u_{n_stack}) == sum_j (lambda^j * q_{j'}(u) * h(u, r, b_j)), where each
     * j maps to some (non-unique) j' and h(u, r, b_j) is either (a) eq(u_{n_j}, r_{n_j}) *
     * eq(u_{> n_j}, b_j) or (b) rot(u_{n_j}, r_{n_j}) * eq(u_{> n_j}, b_j).
     *
     * It is up to the verifier to compute each h(u, r, b_j). Let q_coeffs[j'] be the sum of all
     * lambda^j * h(u, r, b_j) such that j maps to j' - given claims q_{j'}(u), we thus want to
     * assert s_{n_stack}(u_{n_stack}) == sum_{j'} q_{j'}(u) * q_coeffs[j'].
     */

    // proof shape asserts that stacking_openings.len() == layouts.len() = number of commitments
    let mut q_coeffs = proof
        .stacking_openings
        .iter()
        .map(|vec| vec![SC::EF::ZERO; vec.len()])
        .collect_vec();

    // z0 fork, M5: `eq_prism`, the rotation kernel and the indicator depend only on the slice
    // height, so they are computed once per height; the per-claim terms are then evaluated in
    // parallel and summed in claim order (exact field arithmetic: same value as the serial loop).
    let min_n = -(l_skip as isize);
    let kernels: Vec<(SC::EF, SC::EF, SC::EF)> = (min_n..=n_stack as isize)
        .map(|n| {
            let n_lift = n.max(0) as usize;
            if n_lift > n_stack || n_lift >= r.len() {
                return (SC::EF::ZERO, SC::EF::ZERO, SC::EF::ZERO);
            }
            let ind = eval_in_uni(l_skip, n, u[0]);
            let r0_pow;
            let (l, rs_n) = if n.is_negative() {
                r0_pow = [r[0].exp_power_of_2(-n as usize)];
                (l_skip.wrapping_add_signed(n), &r0_pow as &[_])
            } else {
                (l_skip, &r[..=n_lift])
            };
            let eq_prism = eval_eq_prism(l, &u[..=n_lift], rs_n);
            let rot = eval_rot_kernel_prism(l, &u[..=n_lift], rs_n);
            (eq_prism, rot, ind)
        })
        .collect();
    layouts
        .iter()
        .enumerate()
        .zip(q_coeffs.iter_mut())
        .for_each(|((commit_idx, layout), coeffs)| {
            let lambda_indices = &lambda_indices_per_layout[commit_idx];
            let terms: Vec<(usize, SC::EF)> = layout
                .sorted_cols
                .par_iter()
                .enumerate()
                .map(|(col_idx, &(_, _, s))| {
                    let (lambda_idx, need_rot) = lambda_indices[col_idx];
                    let n = s.log_height() as isize - l_skip as isize;
                    let n_lift = n.max(0) as usize;
                    let b = (l_skip + n_lift..l_skip + n_stack)
                        .map(|j| SC::F::from_bool((s.row_idx >> j) & 1 == 1))
                        .collect_vec();
                    let eq_mle = eval_eq_mle(&u[n_lift + 1..], &b);
                    let (eq_prism, rot_kernel_prism, ind) = kernels[(n - min_n) as usize];
                    let mut batched = lambda_sqr_powers[lambda_idx] * eq_prism;
                    if need_rot {
                        batched += lambda_sqr_powers[lambda_idx] * lambda * rot_kernel_prism;
                    }
                    (s.col_idx, eq_mle * batched * ind)
                })
                .collect();
            for (col, term) in terms {
                coeffs[col] += term;
            }
        });

    let final_sum = q_coeffs.iter().zip(proof.stacking_openings.iter()).fold(
        SC::EF::ZERO,
        |acc, (q_coeff_vec, q_j_vec)| {
            acc + q_coeff_vec.iter().zip(q_j_vec.iter()).fold(
                SC::EF::ZERO,
                |acc, (&q_coeff, &q_j)| {
                    transcript.observe_ext(q_j);
                    acc + (q_coeff * q_j)
                },
            )
        },
    );

    #[cfg(feature = "zk")]
    let final_sum = match zk.as_deref_mut() {
        Some(zk) => {
            // The ZK columns follow the trace columns of the common-main commitment.
            let open = &proof.stacking_openings[0];
            let e = zk.layout().zk_cols();
            final_sum + zk.end_stack(&u, &open[open.len() - e..])
        }
        None => final_sum,
    };
    if claim != final_sum {
        return Err(StackedReductionError::FinalSumMismatch { claim, final_sum });
    }

    Ok(u)
}
