use core::cmp::Reverse;

use itertools::{izip, Itertools};
use p3_field::{PrimeCharacteristicRing, TwoAdicField};
use thiserror::Error;

use crate::{
    keygen::types::{MultiStarkVerifyingKey, MultiStarkVerifyingKey0},
    poly_common::Squarable,
    proof::Proof,
    verifier::{
        batch_constraints::BatchConstraintError,
        proof_shape::{verify_proof_shape, ProofShapeError},
        stacked_reduction::StackedReductionError,
        whir::{verify_whir_queries, VerifyWhirError},
    },
    FiatShamirTranscript, StarkProtocolConfig,
};

#[derive(Error, Debug, PartialEq, Eq)]
pub enum VerifierError<EF: core::fmt::Debug + core::fmt::Display + PartialEq + Eq> {
    #[error("Protocol and VerifyingKey has mismatch in SystemParams")]
    SystemParamsMismatch,

    #[error("Trace heights are too large")]
    TraceHeightsTooLarge,

    #[error("Preprocessed trace height does not match verifier trace data")]
    PreprocessedTraceHeightMismatch,

    /// A proof without any traces is always considered invalid.
    #[error("Proof has no traces")]
    EmptyTraces,

    #[error("Proof shape verification failed: {0}")]
    ProofShapeError(#[from] ProofShapeError),

    #[error("Batch constraint verification failed: {0}")]
    BatchConstraintError(#[from] BatchConstraintError<EF>),

    #[error("Stacked reduction verification failed: {0}")]
    StackedReductionError(#[from] StackedReductionError<EF>),

    #[error("Whir verification failed: {0}")]
    WhirError(#[from] VerifyWhirError),

    /// z0 fork (feature `zk`): the mask opening or the ZK section failed.
    #[cfg(feature = "zk")]
    #[error("ZK section verification failed: {0}")]
    ZkError(String),
}

pub mod batch_constraints;
pub mod evaluator;
pub mod masked_source;
pub mod mask_pcs;
pub mod fractional_sumcheck_gkr;
pub mod proof_shape;
pub mod stacked_reduction;
#[cfg(all(test, not(feature = "zk")))]
mod transcript_extractor;
pub mod whir;

/// z0 fork: the verifier's ZK layer (feature `zk`); without the feature an uninhabited-in-use
/// placeholder, so the hooked internal functions keep one signature and the plain paths pass
/// `None`.
#[cfg(feature = "zk")]
pub(crate) type ZkV<'a, SC> = crate::zk::protocol::ZkVerifier<'a, SC>;
#[cfg(not(feature = "zk"))]
pub(crate) type ZkV<'a, SC> = core::marker::PhantomData<&'a SC>;

/// Owned metadata from the unchanged native shape, preamble and height checks.
/// No source claims or proof data are copied into this internal state.
pub(crate) struct PreparedVerification<F> {
    pub(crate) layouts: Vec<crate::prover::stacked_pcs::StackedLayout>,
    pub(crate) trace_id_to_air_id: Vec<usize>,
    pub(crate) n_per_trace: Vec<isize>,
    pub(crate) omega_skip_pows: Vec<F>,
}

pub fn verify<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    config: &SC,
    mvk: &MultiStarkVerifyingKey<SC>,
    proof: &Proof<SC>,
    transcript: &mut TS,
) -> Result<(), VerifierError<SC::EF>>
where
    SC::EF: p3_field::TwoAdicField,
{
    verify_queries(config, mvk, proof, transcript).map(|_| ())
}

/// z0 fork: [`verify`] that also returns the WHIR query indices of every round of the main
/// opening, in sampling order.
pub fn verify_queries<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    config: &SC,
    mvk: &MultiStarkVerifyingKey<SC>,
    proof: &Proof<SC>,
    transcript: &mut TS,
) -> Result<Vec<Vec<u64>>, VerifierError<SC::EF>>
where
    SC::EF: p3_field::TwoAdicField,
{
    let mut queries = Vec::new();
    verify_inner(config, mvk, proof, transcript, Some(&mut queries), None, None)?;
    Ok(queries)
}

/// z0 fork: [`verify`] of a proof whose WHIR openings of the main opening `fill` supplies round
/// by round ([`whir::verify_whir_filled`]); the rest of the proof is checked as it stands.
pub fn verify_filled<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    config: &SC,
    mvk: &MultiStarkVerifyingKey<SC>,
    proof: &Proof<SC>,
    transcript: &mut TS,
    fill: &mut whir::WhirFill<'_, SC>,
) -> Result<(), VerifierError<SC::EF>>
where
    SC::EF: p3_field::TwoAdicField,
{
    verify_inner(config, mvk, proof, transcript, None, Some(fill), None)
}

/// z0 fork: [`verify_filled`] of a proof without the column openings of its preprocessed traces,
/// which `prep` computes once the batch point is sampled.
pub fn verify_filled_prep<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    config: &SC,
    mvk: &MultiStarkVerifyingKey<SC>,
    proof: &Proof<SC>,
    transcript: &mut TS,
    fill: &mut whir::WhirFill<'_, SC>,
    prep: &mut batch_constraints::PrepFill<'_, SC::EF>,
) -> Result<(), VerifierError<SC::EF>>
where
    SC::EF: p3_field::TwoAdicField,
{
    verify_inner(config, mvk, proof, transcript, None, Some(fill), Some(prep))
}

#[cfg(not(feature = "zk"))]
fn verify_inner<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    config: &SC,
    mvk: &MultiStarkVerifyingKey<SC>,
    proof: &Proof<SC>,
    transcript: &mut TS,
    queries: Option<&mut Vec<Vec<u64>>>,
    fill: Option<&mut whir::WhirFill<'_, SC>>,
    mut prep: Option<&mut batch_constraints::PrepFill<'_, SC::EF>>,
) -> Result<(), VerifierError<SC::EF>>
where
    SC::EF: p3_field::TwoAdicField,
{
    let prepared = prepare_verification(config, mvk, proof, transcript)?;
    let r = batch_constraints::verify_zerocheck_and_logup_with::<SC, TS>(
        transcript,
        &mvk.inner,
        &proof.public_values,
        &proof.gkr_proof,
        &proof.batch_constraint_proof,
        &prepared.trace_id_to_air_id,
        &prepared.n_per_trace,
        &prepared.omega_skip_pows,
        None,
        prep.as_deref_mut(),
    )?;
    let openings = prep.and_then(|p| p.filled.as_ref());
    verify_pcs_continuation(config, mvk, proof, transcript, &prepared, &r, None, queries, fill, openings)
}

/// z0 fork, feature `zk` (M3.4-M3.6): GKR is ZK-GKR, the batch sumcheck is masked and runs on
/// blinded columns, the stacked reduction also proves the mask functionals and blinding offsets
/// and is masked by the committed `R` columns, which live in the common-main commitment.
#[cfg(feature = "zk")]
fn verify_inner<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    config: &SC,
    mvk: &MultiStarkVerifyingKey<SC>,
    proof: &Proof<SC>,
    transcript: &mut TS,
    queries: Option<&mut Vec<Vec<u64>>>,
    fill: Option<&mut whir::WhirFill<'_, SC>>,
    mut prep: Option<&mut batch_constraints::PrepFill<'_, SC::EF>>,
) -> Result<(), VerifierError<SC::EF>>
where
    SC::EF: p3_field::TwoAdicField,
{
    let prepared = prepare_verification(config, mvk, proof, transcript)?;
    // Plain parameters: the proof has no ZK layer and its ZK section is empty.
    let mut zk = if mvk.inner.params.plain {
        None
    } else {
        let layout = crate::decode::zk_layout_from_preamble(&mvk.inner, &proof.trace_vdata);
        Some(crate::zk::protocol::ZkVerifier::new(layout, &proof.zk))
    };
    let r = batch_constraints::verify_zerocheck_and_logup_with::<SC, TS>(
        transcript,
        &mvk.inner,
        &proof.public_values,
        &proof.gkr_proof,
        &proof.batch_constraint_proof,
        &prepared.trace_id_to_air_id,
        &prepared.n_per_trace,
        &prepared.omega_skip_pows,
        zk.as_mut(),
        prep.as_deref_mut(),
    )?;
    let openings = prep.and_then(|p| p.filled.as_ref());
    verify_pcs_continuation(config, mvk, proof, transcript, &prepared, &r, zk.as_mut(), queries, fill, openings)
}

/// Shared original verification preamble. Legacy ordering, shape and height checks remain
/// unchanged. Experimental callers must bind their independent application statement too.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn prepare_verification<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    config: &SC,
    mvk: &MultiStarkVerifyingKey<SC>,
    proof: &Proof<SC>,
    transcript: &mut TS,
) -> Result<PreparedVerification<SC::F>, VerifierError<SC::EF>> {
    if config.params() != &mvk.inner.params {
        return Err(VerifierError::SystemParamsMismatch);
    }
    let trace_vdata = &proof.trace_vdata;
    let &MultiStarkVerifyingKey {
        inner: mvk,
        pre_hash: mvk_pre_hash,
    } = &mvk;
    let &MultiStarkVerifyingKey0 {
        params,
        per_air,
        trace_height_constraints,
        ..
    } = &mvk;
    let l_skip = params.l_skip;
    // Total number of AIRs is in vkey, committed to in vk_pre_hash
    let num_airs = per_air.len();
    // Number of present traces. This is implicitly hashed via the
    // transcript.observe(is_air_present) below.
    let num_traces = trace_vdata.iter().flatten().collect_vec().len();
    if num_traces == 0 {
        return Err(VerifierError::EmptyTraces);
    }
    // We verify the proof shape early to return error and prevent later panics
    let layouts = verify_proof_shape::<SC>(mvk, proof)?;

    let mut trace_id_to_air_id: Vec<usize> = (0..num_airs).collect();
    trace_id_to_air_id.sort_by_key(|&air_id| {
        (
            trace_vdata[air_id].is_none(),
            trace_vdata[air_id]
                .as_ref()
                .map(|vdata| Reverse(vdata.log_height)),
            air_id,
        )
    });
    trace_id_to_air_id.truncate(num_traces);

    for constraint in trace_height_constraints {
        let sum = trace_id_to_air_id
            .iter()
            .map(|&air_id| {
                let log_height = trace_vdata[air_id].as_ref().unwrap().log_height;
                // Proof shape will check n <= n_stack is in bounds
                (1 << log_height.max(l_skip)) as u64 * constraint.coefficients[air_id] as u64
            })
            .sum::<u64>();
        if sum >= constraint.threshold as u64 {
            return Err(VerifierError::TraceHeightsTooLarge);
        }
    }

    let omega_skip = SC::F::two_adic_generator(l_skip);
    let omega_skip_pows = omega_skip.powers().take(1 << l_skip).collect_vec();

    // Preamble
    transcript.observe_commit(*mvk_pre_hash);
    transcript.observe_commit(proof.common_main_commit);

    for (trace_vdata, avk, pvs) in izip!(&proof.trace_vdata, per_air, &proof.public_values) {
        let is_air_present = trace_vdata.is_some();

        // Proof shape asserts that vk.is_required => is_air_present (see
        // ProofShapeVDataError::RequiredAirNoVData)
        if !avk.is_required {
            transcript.observe(SC::F::from_bool(is_air_present));
        }
        if let Some(trace_vdata) = trace_vdata {
            if let Some(pdata) = avk.preprocessed_data.as_ref() {
                if (pdata.hypercube_dim + l_skip as isize) as usize != trace_vdata.log_height {
                    return Err(VerifierError::PreprocessedTraceHeightMismatch);
                }
                transcript.observe_commit(pdata.commit);
            } else {
                transcript.observe(SC::F::from_usize(trace_vdata.log_height));
            }
            debug_assert_eq!(
                avk.params.width.cached_mains.len(),
                trace_vdata.cached_commitments.len()
            );
            for commit in &trace_vdata.cached_commitments {
                transcript.observe_commit(*commit);
            }
            debug_assert_eq!(avk.params.num_public_values, pvs.len());
        }
        for pv in pvs {
            transcript.observe(*pv);
        }
    }

    // n_per_trace.len() = num_traces
    let n_per_trace: Vec<isize> = trace_id_to_air_id
        .iter()
        .map(|&air_id| trace_vdata[air_id].as_ref().unwrap().log_height as isize - l_skip as isize)
        .collect();
    Ok(PreparedVerification { layouts, trace_id_to_air_id, n_per_trace, omega_skip_pows })
}

/// Finish the unchanged native stacking and WHIR checks using the original column openings.
/// This internal continuation alone supplies no lookup, source or mask acceptance authority.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn verify_pcs_continuation<SC: StarkProtocolConfig, TS: FiatShamirTranscript<SC>>(
    config: &SC,
    mvk: &MultiStarkVerifyingKey<SC>,
    proof: &Proof<SC>,
    transcript: &mut TS,
    prepared: &PreparedVerification<SC::F>,
    r: &[SC::EF],
    zk: Option<&mut ZkV<'_, SC>>,
    queries: Option<&mut Vec<Vec<u64>>>,
    fill: Option<&mut whir::WhirFill<'_, SC>>,
    column_openings: Option<&Vec<Vec<Vec<SC::EF>>>>,
) -> Result<(), VerifierError<SC::EF>> {
    let per_air = &mvk.inner.per_air;
    let params = &mvk.inner.params;
    let trace_vdata = &proof.trace_vdata;
    let trace_id_to_air_id = &prepared.trace_id_to_air_id;
    let layouts = &prepared.layouts;
    let omega_skip_pows = &prepared.omega_skip_pows;
    let l_skip = params.l_skip;
    let stacking_proof = &proof.stacking_proof;
    let whir_proof = &proof.whir_proof;
    let common_main_commit = &proof.common_main_commit;
    let present = trace_id_to_air_id.iter().map(|&air_id| &per_air[air_id]).collect_vec();
    let rot_per_commit = crate::keygen::types::rot_columns_per_commit(&present);
    let has_prep_per_trace = trace_id_to_air_id
        .iter()
        .map(|&air_id| per_air[air_id].preprocessed_data.is_some())
        .collect_vec();
    debug_assert!(trace_id_to_air_id.iter().all(|&air_id| {
        trace_vdata[air_id].as_ref().unwrap().cached_commitments.len() == per_air[air_id].num_cached_mains()
    }));

    let u_prism = stacked_reduction::verify_stacked_reduction_with::<SC, TS>(
        transcript,
        stacking_proof,
        layouts,
        &rot_per_commit,
        l_skip,
        params.n_stack,
        column_openings.unwrap_or(&proof.batch_constraint_proof.column_openings),
        r,
        omega_skip_pows,
        Some(&has_prep_per_trace),
        zk,
    )?;

    let (&u0, u_rest) = u_prism.split_first().unwrap();
    let u_cube = u0
        .exp_powers_of_2()
        .take(l_skip)
        .chain(u_rest.iter().copied())
        .collect_vec();

    let mut commits = vec![*common_main_commit];
    #[cfg(feature = "shared-preprocessed")]
    if let Some(preprocessed) = trace_id_to_air_id
        .iter()
        .find_map(|&air_id| per_air[air_id].preprocessed_data.as_ref())
    {
        commits.push(preprocessed.commit);
    }
    for &air_id in trace_id_to_air_id.iter() {
        #[cfg(not(feature = "shared-preprocessed"))]
        if let Some(preprocessed) = &per_air[air_id].preprocessed_data {
            commits.push(preprocessed.commit);
        }
        commits.extend(&trace_vdata[air_id].as_ref().unwrap().cached_commitments);
    }

    let openings = &stacking_proof.stacking_openings;
    if let Some(fill) = fill {
        whir::verify_whir_filled::<SC, TS>(transcript, config, whir_proof, openings, &commits, &u_cube, fill)?;
        return Ok(());
    }
    let sampled = verify_whir_queries::<SC, TS>(transcript, config, whir_proof, openings, &commits, &u_cube)?;
    if let Some(queries) = queries {
        *queries = sampled;
    }

    Ok(())
}
