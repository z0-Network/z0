use itertools::{izip, Itertools};
use p3_field::PrimeCharacteristicRing;
use p3_util::log2_strict_usize;
use tracing::{info, info_span, instrument};

#[cfg(feature = "metrics")]
use crate::prover::metrics::trace_metrics;
use crate::{
    proof::{BatchConstraintProof, GkrProof, Proof, StackingProof, TraceVData, WhirProof},
    FiatShamirTranscript, StarkProtocolConfig,
};

mod cpu_backend;
pub mod error;
mod hal;
mod logup_zerocheck;
/// Isolated experimental coordinated fraction-mask construction; no production integration.
pub mod masked_fraction;
/// Isolated experimental GKR/quartic reduction returning only pending source/opening obligations.
pub mod masked_terminal;
/// Experimental original-source batch/PCS producer; R/S mask authentication remains pending.
pub mod masked_source;
/// Experimental real PCS openings for source-bound mask coefficient commitments.
pub mod mask_pcs;
/// Explicit caller-supplied precommit unused-tail construction.
pub mod precommit_padding;
/// Fixed-view one-fold algebraic analysis only; no default protocol path.
#[cfg(feature = "test-utils")]
pub mod onefold_coupling;
/// Deterministic-coin chronological ideal one-oracle analysis only.
#[cfg(feature = "test-utils")]
pub mod onefold_ideal_view;
/// Shared owned source-mask kernel adapter; pending analysis only.
#[cfg(feature = "test-utils")]
pub mod source_mask_adapter;
/// Immutable primitive masks and pending joint corrections only.
#[cfg(feature = "test-utils")]
pub mod joint_source_corrections;
/// Isolated actual joint producer, with no accepting consumer.
#[cfg(feature = "test-utils")]
pub mod joint_masked_source;
/// Isolated ordinary two-word native PCS binding, not a private source verifier.
#[cfg(feature = "test-utils")]
pub mod basis_word_pcs;
mod matrix;
pub mod metrics;
pub mod poly;
pub mod stacked_pcs;
pub mod stacked_reduction;
pub mod sumcheck;
mod types;
pub mod whir;

pub use cpu_backend::*;
pub use error::*;
pub use hal::*;
pub use logup_zerocheck::*;
pub use matrix::*;
pub use types::*;

/// z0 fork: the prover's ZK layer (feature `zk`); without the feature a placeholder, so the hooked
/// drivers keep one signature and the plain paths pass `None`.
#[cfg(feature = "zk")]
pub type ZkP<'a, SC> = crate::zk::protocol::ZkProver<'a, SC>;
#[cfg(not(feature = "zk"))]
pub type ZkP<'a, SC> = core::marker::PhantomData<&'a SC>;

/// z0 fork, feature `zk`: add the (already `rho`-scaled) mask part to message coefficients.
#[cfg(feature = "zk")]
pub(crate) fn zk_add<EF: Copy + core::ops::Add<Output = EF>>(msg: &[EF], mask: &[EF]) -> Vec<EF> {
    debug_assert_eq!(msg.len(), mask.len());
    msg.iter().zip(mask).map(|(&a, &b)| a + b).collect()
}

/// Trait for STARK/SNARK proving at the highest abstraction level.
pub trait Prover {
    type ProvingKeyView<'a>
    where
        Self: 'a;
    type ProvingContext<'a>
    where
        Self: 'a;
    type Proof;
    type Error;

    /// The prover should own the challenger, whose state mutates during proving.
    fn prove<'a>(
        &'a mut self,
        pk: Self::ProvingKeyView<'a>,
        ctx: Self::ProvingContext<'a>,
    ) -> Result<Self::Proof, Self::Error>;
}

pub struct Coordinator<SC: StarkProtocolConfig, PB: ProverBackend, PD, TS> {
    pub backend: PB,
    pub device: PD,
    pub(crate) transcript: TS,
    _sc: std::marker::PhantomData<SC>,
}

impl<SC: StarkProtocolConfig, PB: ProverBackend, PD, TS> Coordinator<SC, PB, PD, TS> {
    pub fn new(backend: PB, device: PD, transcript: TS) -> Self {
        Self {
            backend,
            device,
            transcript,
            _sc: std::marker::PhantomData,
        }
    }
}

/// The proof without the ZK layer: always without feature `zk`, and for parameters marked
/// `plain` with it. Merkle leaves stay salted when the build hides them.
impl<SC, PB, PD, TS> Coordinator<SC, PB, PD, TS>
where
    SC: StarkProtocolConfig,
    PB: ProverBackend<Val = SC::F, Challenge = SC::EF, Commitment = SC::Digest>,
    PD: ProverDevice<PB, TS>,
    PD::Artifacts: Into<PD::OpeningPoints>,
    PD::PartialProof: Into<(GkrProof<SC>, BatchConstraintProof<SC>)>,
    PD::OpeningProof: Into<(StackingProof<SC>, WhirProof<SC>)>,
    TS: FiatShamirTranscript<SC>,
{
    fn prove_plain(
        &mut self,
        mpk: &DeviceMultiStarkProvingKey<PB>,
        unsorted_ctx: ProvingContext<PB>,
    ) -> Result<Proof<SC>, <PD as ProverDevice<PB, TS>>::Error> {
        let transcript = &mut self.transcript;
        transcript.observe_commit(mpk.vk_pre_hash);

        let ctx = unsorted_ctx.into_sorted();
        // `ctx` should NOT be permuted anymore: the ordering by `trace_idx` is now fixed.

        let num_airs_present = ctx.per_trace.len();
        info!(num_airs_present);

        let _main_commit_span = info_span!("prover.main_trace_commit", phase = "prover").entered();
        let (common_main_commit, common_main_pcs_data) = {
            let traces = ctx
                .common_main_traces()
                .map(|(_, trace)| trace)
                .collect_vec();
            #[cfg(feature = "hiding-merkle")]
            {
                self.device.commit_hiding(&traces)?
            }
            #[cfg(not(feature = "hiding-merkle"))]
            {
                self.device.commit(&traces)?
            }
        };

        let mut trace_vdata: Vec<Option<TraceVData<SC>>> = vec![None; mpk.per_air.len()];
        let mut public_values: Vec<Vec<SC::F>> = vec![Vec::new(); mpk.per_air.len()];

        // Hypercube dimension per trace (present AIR)
        for (air_id, trace_ctx) in &ctx.per_trace {
            let trace_height = trace_ctx.common_main.height();
            let log_height = log2_strict_usize(trace_height);

            trace_vdata[*air_id] = Some(TraceVData::<SC> {
                log_height,
                cached_commitments: trace_ctx
                    .cached_mains
                    .iter()
                    .map(|cd| cd.commitment)
                    .collect(),
            });
            public_values[*air_id] = trace_ctx.public_values.clone();
        }
        #[cfg(feature = "metrics")]
        trace_metrics::<SC, _>(mpk, &trace_vdata).emit();

        // Only observe commits for present AIRs.
        // Commitments order:
        // - 1 commitment of all common main traces
        // - for each air:
        //   - preprocessed commit if present
        //   - for each cached main trace
        //     - 1 commitment
        transcript.observe_commit(common_main_commit);
        drop(_main_commit_span);

        for (trace_vdata, pvs, pk) in izip!(&trace_vdata, &public_values, &mpk.per_air) {
            if !pk.vk.is_required {
                transcript.observe(SC::F::from_bool(trace_vdata.is_some()));
            }
            if let Some(trace_vdata) = trace_vdata {
                if let Some(cd) = &pk.preprocessed_data {
                    transcript.observe_commit(cd.commitment);
                } else {
                    transcript.observe(SC::F::from_usize(trace_vdata.log_height));
                }
                for commit in &trace_vdata.cached_commitments {
                    transcript.observe_commit(*commit);
                }
            }
            for pv in pvs {
                transcript.observe(*pv);
            }
        }

        let (constraints_proof, r) =
            self.device
                .prove_rap_constraints(transcript, mpk, &ctx, &common_main_pcs_data)?;

        let opening_proof =
            self.device
                .prove_openings(transcript, mpk, ctx, common_main_pcs_data, r.into())?;

        let (gkr_proof, batch_constraint_proof) = constraints_proof.into();
        let (stacking_proof, whir_proof) = opening_proof.into();

        Ok(Proof::<SC> {
            public_values,
            trace_vdata,
            common_main_commit,
            gkr_proof,
            batch_constraint_proof,
            stacking_proof,
            whir_proof,
            #[cfg(feature = "zk")]
            zk: crate::zk::protocol::ZkProofData::empty_for_experimental(),
        })
    }
}

#[cfg(not(feature = "zk"))]
impl<SC, PB, PD, TS> Prover for Coordinator<SC, PB, PD, TS>
where
    SC: StarkProtocolConfig,
    PB: ProverBackend<Val = SC::F, Challenge = SC::EF, Commitment = SC::Digest>,
    PD: ProverDevice<PB, TS>,
    PD::Artifacts: Into<PD::OpeningPoints>,
    PD::PartialProof: Into<(GkrProof<SC>, BatchConstraintProof<SC>)>,
    PD::OpeningProof: Into<(StackingProof<SC>, WhirProof<SC>)>,
    TS: FiatShamirTranscript<SC>,
{
    type Proof = Proof<SC>;
    type Error = <PD as ProverDevice<PB, TS>>::Error;
    type ProvingKeyView<'a>
        = &'a DeviceMultiStarkProvingKey<PB>
    where
        Self: 'a;

    type ProvingContext<'a>
        = ProvingContext<PB>
    where
        Self: 'a;

    /// Specialized prove for InteractiveAirs.
    /// Handles trace generation of the permutation traces.
    /// Assumes the main traces have been generated and committed already.
    ///
    /// The [DeviceMultiStarkProvingKey] should already be filtered to only include the relevant
    /// AIR's proving keys.
    #[instrument(
        name = "stark_prove_excluding_trace",
        level = "info",
        skip_all,
        fields(phase = "prover")
    )]
    fn prove<'a>(
        &'a mut self,
        mpk: &'a DeviceMultiStarkProvingKey<PB>,
        unsorted_ctx: ProvingContext<PB>,
    ) -> Result<Self::Proof, Self::Error> {
        self.prove_plain(mpk, unsorted_ctx)
    }
}

/// z0 fork, feature `zk` (M3.4): the zero-knowledge coordinator.
#[cfg(feature = "zk")]
impl<SC, PB, PD, TS> Prover for Coordinator<SC, PB, PD, TS>
where
    SC: StarkProtocolConfig,
    PB: ProverBackend<Val = SC::F, Challenge = SC::EF, Commitment = SC::Digest>,
    PD: ProverDevice<PB, TS> + ZkProverDevice<SC, PB, TS>,
    PD::Artifacts: Into<PD::OpeningPoints>,
    PD::PartialProof: Into<(GkrProof<SC>, BatchConstraintProof<SC>)>,
    PD::OpeningProof: Into<(StackingProof<SC>, WhirProof<SC>)>,
    TS: FiatShamirTranscript<SC>,
{
    type Proof = Proof<SC>;
    type Error = <PD as ProverDevice<PB, TS>>::Error;
    type ProvingKeyView<'a>
        = &'a DeviceMultiStarkProvingKey<PB>
    where
        Self: 'a;

    type ProvingContext<'a>
        = ProvingContext<PB>
    where
        Self: 'a;

    /// Specialized prove for InteractiveAirs.
    /// Handles trace generation of the permutation traces.
    /// Assumes the main traces have been generated and committed already.
    ///
    /// The [DeviceMultiStarkProvingKey] should already be filtered to only include the relevant
    /// AIR's proving keys.
    #[instrument(
        name = "stark_prove_excluding_trace",
        level = "info",
        skip_all,
        fields(phase = "prover")
    )]
    fn prove<'a>(
        &'a mut self,
        mpk: &'a DeviceMultiStarkProvingKey<PB>,
        unsorted_ctx: ProvingContext<PB>,
    ) -> Result<Self::Proof, Self::Error> {
        if mpk.params.plain {
            return self.prove_plain(mpk, unsorted_ctx);
        }
        let transcript = &mut self.transcript;
        transcript.observe_commit(mpk.vk_pre_hash);

        let ctx = unsorted_ctx.into_sorted();
        // `ctx` should NOT be permuted anymore: the ordering by `trace_idx` is now fixed.

        let num_airs_present = ctx.per_trace.len();
        info!(num_airs_present);

        // z0 fork, feature `zk`: all ZK randomness of the proof (OS CSPRNG), sampled before the
        // common-main commitment, which also holds the mask table and `R_1, R_2` (M3.6).
        let layout = {
            let traces: Vec<crate::zk::protocol::ZkTraceShape> = ctx
                .per_trace
                .iter()
                .map(|(air_id, trace_ctx)| {
                    crate::zk::protocol::ZkTraceShape::from_vk(
                        &mpk.per_air[*air_id].vk,
                        log2_strict_usize(trace_ctx.common_main.height()),
                    )
                })
                .collect();
            let layout = crate::zk::protocol::ZkLayout::new(&mpk.params, mpk.max_constraint_degree, SC::D_EF, traces);
            #[cfg(feature = "keccak-gkr")]
            let layout = {
                let present: Vec<(usize, usize)> = ctx
                    .per_trace
                    .iter()
                    .map(|(air, t)| (*air, log2_strict_usize(t.common_main.height())))
                    .collect();
                layout.with_keccak(&mpk.keccak, &present)
            };
            layout
        };
        let mut zk = crate::zk::protocol::ZkProver::<SC>::new(layout);

        let _main_commit_span = info_span!("prover.main_trace_commit", phase = "prover").entered();
        let (common_main_commit, common_main_pcs_data) = {
            let traces = ctx
                .common_main_traces()
                .map(|(_, trace)| trace)
                .collect_vec();
            self.device.zk_commit_main(&traces, &mut zk)?
        };

        let mut trace_vdata: Vec<Option<TraceVData<SC>>> = vec![None; mpk.per_air.len()];
        let mut public_values: Vec<Vec<SC::F>> = vec![Vec::new(); mpk.per_air.len()];

        // Hypercube dimension per trace (present AIR)
        for (air_id, trace_ctx) in &ctx.per_trace {
            let trace_height = trace_ctx.common_main.height();
            let log_height = log2_strict_usize(trace_height);

            trace_vdata[*air_id] = Some(TraceVData::<SC> {
                log_height,
                cached_commitments: trace_ctx
                    .cached_mains
                    .iter()
                    .map(|cd| cd.commitment)
                    .collect(),
            });
            public_values[*air_id] = trace_ctx.public_values.clone();
        }
        #[cfg(feature = "metrics")]
        trace_metrics::<SC, _>(mpk, &trace_vdata).emit();

        // Only observe commits for present AIRs.
        // Commitments order:
        // - 1 commitment of all common main traces
        // - for each air:
        //   - preprocessed commit if present
        //   - for each cached main trace
        //     - 1 commitment
        transcript.observe_commit(common_main_commit);
        drop(_main_commit_span);

        for (trace_vdata, pvs, pk) in izip!(&trace_vdata, &public_values, &mpk.per_air) {
            if !pk.vk.is_required {
                transcript.observe(SC::F::from_bool(trace_vdata.is_some()));
            }
            if let Some(trace_vdata) = trace_vdata {
                if let Some(cd) = &pk.preprocessed_data {
                    transcript.observe_commit(cd.commitment);
                } else {
                    transcript.observe(SC::F::from_usize(trace_vdata.log_height));
                }
                for commit in &trace_vdata.cached_commitments {
                    transcript.observe_commit(*commit);
                }
            }
            for pv in pvs {
                transcript.observe(*pv);
            }
        }

        let (constraints_proof, r) = self.device.prove_rap_constraints_zk(
            transcript,
            mpk,
            &ctx,
            &common_main_pcs_data,
            &mut zk,
        )?;

        let opening_proof = self.device.prove_openings_zk(
            transcript,
            mpk,
            ctx,
            common_main_pcs_data,
            r.into(),
            &mut zk,
        )?;
        let zk = zk.finish();

        let (gkr_proof, batch_constraint_proof) = constraints_proof.into();
        let (stacking_proof, whir_proof) = opening_proof.into();

        Ok(Proof::<SC> {
            public_values,
            trace_vdata,
            common_main_commit,
            gkr_proof,
            batch_constraint_proof,
            stacking_proof,
            whir_proof,
            zk,
        })
    }
}
