use std::marker::PhantomData;

use itertools::Itertools;
use openvm_cuda_common::memory_manager::MemTracker;
use openvm_stark_backend::{
    poly_common::Squarable,
    proof::*,
    prover::{
        DeviceMultiStarkProvingKey, DeviceStarkProvingKey, MultiRapProver, OpeningProver,
        ProverBackend, ProverDevice, ProvingContext, TraceCommitter,
    },
};
use tracing::instrument;

use crate::{
    base::DeviceMatrix,
    hash_scheme::{DefaultHashScheme, GpuHashScheme},
    merkle_tree::{MerkleProofQueryDigest, MerkleTreeConstructor},
    prelude::{D_EF, EF, F},
    sponge::GpuFiatShamirTranscript,
    stacked_pcs::{stacked_commit, StackedPcsDataGpu},
    whir::prove_whir_opening_gpu,
    AirDataGpu, GpuDevice, ProverError,
};

/// Generic GPU prover backend parameterised by a hash scheme `HS`.
///
/// Use the [`GpuBackend`] type alias to refer to the concrete BabyBear-Poseidon2
/// backend without spelling out the generic parameter.
#[derive(Clone, Copy)]
pub struct GenericGpuBackend<HS: GpuHashScheme>(PhantomData<HS>);

impl<HS: GpuHashScheme> Default for GenericGpuBackend<HS> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

/// Concrete GPU backend using the default BabyBear-Poseidon2 hash scheme.
pub type GpuBackend = GenericGpuBackend<DefaultHashScheme>;

impl<HS: GpuHashScheme> ProverBackend for GenericGpuBackend<HS> {
    const CHALLENGE_EXT_DEGREE: u8 = D_EF as u8;

    type Val = F;
    type Challenge = EF;
    type Commitment = HS::Digest;
    type Matrix = DeviceMatrix<F>;
    type PcsData = StackedPcsDataGpu<F, HS::Digest>;
    type OtherAirData = AirDataGpu;

    fn constraint_eval_buffer_size(pk: &DeviceStarkProvingKey<Self>) -> usize {
        pk.other_data.zerocheck_round0.inner.buffer_size as usize
    }
}

impl<HS: GpuHashScheme> TraceCommitter<GenericGpuBackend<HS>> for GpuDevice
where
    HS::MerkleHash: MerkleTreeConstructor,
{
    type Error = ProverError;

    #[allow(clippy::type_complexity)]
    #[instrument(name = "prover.commit", skip_all, fields(phase = "prover"))]
    fn commit(
        &self,
        traces: &[&DeviceMatrix<F>],
    ) -> Result<(HS::Digest, StackedPcsDataGpu<F, HS::Digest>), Self::Error> {
        let cfg = self.params();
        stacked_commit::<HS::MerkleHash>(
            cfg.l_skip,
            cfg.n_stack,
            cfg.log_blowup,
            cfg.k_whir(),
            traces,
            *self.prover_config(),
            cfg.whir.leaf,
            &self.device_ctx,
        )
    }

    /// z0 fork, hiding Merkle: common main commitment with salted leaves (one salt of
    /// `SC::MERKLE_SALT_ELEMS` base coefficients per query group), as `CpuDevice::commit_hiding`.
    #[cfg(feature = "hiding-merkle")]
    #[allow(clippy::type_complexity)]
    #[instrument(name = "prover.commit_hiding", skip_all, fields(phase = "prover"))]
    fn commit_hiding(
        &self,
        traces: &[&DeviceMatrix<F>],
    ) -> Result<(HS::Digest, StackedPcsDataGpu<F, HS::Digest>), Self::Error> {
        use openvm_stark_backend::StarkProtocolConfig;
        let salt_elems = <HS::SC as StarkProtocolConfig>::MERKLE_SALT_ELEMS;
        let cfg = self.params();
        crate::stacked_pcs::stacked_commit_hiding::<HS::MerkleHash>(
            cfg.l_skip,
            cfg.n_stack,
            cfg.log_blowup,
            cfg.k_whir(),
            traces,
            *self.prover_config(),
            salt_elems,
            cfg.whir.leaf,
            &self.device_ctx,
        )
    }
}

impl<HS: GpuHashScheme, TS: GpuFiatShamirTranscript<HS::SC>> ProverDevice<GenericGpuBackend<HS>, TS>
    for GpuDevice
where
    HS::MerkleHash: MerkleTreeConstructor,
    HS::Digest: MerkleProofQueryDigest,
{
    type Error = ProverError;
    type DeviceCtx = openvm_cuda_common::stream::GpuDeviceCtx;

    fn device_ctx(&self) -> &openvm_cuda_common::stream::GpuDeviceCtx {
        &self.device_ctx
    }
}

impl<HS: GpuHashScheme, TS: GpuFiatShamirTranscript<HS::SC>>
    MultiRapProver<GenericGpuBackend<HS>, TS> for GpuDevice
{
    type PartialProof = (GkrProof<HS::SC>, BatchConstraintProof<HS::SC>);
    /// The random opening point `r` where the batch constraint sumcheck reduces to evaluation
    /// claims of trace matrices `T, T_{rot}` at `r_{n_T}`.
    type Artifacts = Vec<EF>;
    type Error = ProverError;

    #[allow(clippy::type_complexity)]
    #[instrument(name = "prover.rap_constraints", skip_all, fields(phase = "prover"))]
    fn prove_rap_constraints(
        &self,
        transcript: &mut TS,
        mpk: &DeviceMultiStarkProvingKey<GenericGpuBackend<HS>>,
        ctx: &ProvingContext<GenericGpuBackend<HS>>,
        _common_main_pcs_data: &StackedPcsDataGpu<F, HS::Digest>,
    ) -> Result<((GkrProof<HS::SC>, BatchConstraintProof<HS::SC>), Vec<EF>), Self::Error> {
        let mem = MemTracker::start_and_reset_peak("prover.rap_constraints");
        let save_memory = self.prover_config().zerocheck_save_memory;
        // Threshold for monomial evaluation path based on proof type:
        // - App proofs (log_blowup=1): higher threshold (512)
        // - Recursion proofs: lower threshold (64)
        let monomial_num_y_threshold = if self.params().log_blowup == 1 {
            512
        } else {
            64
        };
        let _ = (save_memory, monomial_num_y_threshold);
        let out = self.prove_rap_constraints_with::<HS, TS>(transcript, mpk, ctx, None)?;
        mem.emit_metrics();
        Ok(out)
    }
}

impl GpuDevice {
    /// [MultiRapProver::prove_rap_constraints] with the optional ZK layer (z0 fork, zk).
    #[allow(clippy::type_complexity)]
    fn prove_rap_constraints_with<HS: GpuHashScheme, TS: GpuFiatShamirTranscript<HS::SC>>(
        &self,
        transcript: &mut TS,
        mpk: &DeviceMultiStarkProvingKey<GenericGpuBackend<HS>>,
        ctx: &ProvingContext<GenericGpuBackend<HS>>,
        zk: Option<&mut openvm_stark_backend::prover::ZkP<'_, HS::SC>>,
    ) -> Result<((GkrProof<HS::SC>, BatchConstraintProof<HS::SC>), Vec<EF>), ProverError> {
        let save_memory = self.prover_config().zerocheck_save_memory;
        let monomial_num_y_threshold = if self.params().log_blowup == 1 {
            512
        } else {
            64
        };
        let (gkr_proof, batch_constraint_proof, r) =
            crate::logup_zerocheck::prove_zerocheck_and_logup_gpu_with::<HS, TS>(
                transcript,
                mpk,
                ctx,
                save_memory,
                monomial_num_y_threshold,
                self.sm_count(),
                &self.device_ctx,
                zk,
            )?;
        Ok(((gkr_proof, batch_constraint_proof), r))
    }

    /// [OpeningProver::prove_openings] with the optional ZK layer (z0 fork, zk).
    #[allow(clippy::type_complexity)]
    fn prove_openings_with<HS, TS>(
        &self,
        transcript: &mut TS,
        mpk: &DeviceMultiStarkProvingKey<GenericGpuBackend<HS>>,
        ctx: ProvingContext<GenericGpuBackend<HS>>,
        common_main_pcs_data: StackedPcsDataGpu<F, HS::Digest>,
        r: Vec<EF>,
        zk: Option<&mut openvm_stark_backend::prover::ZkP<'_, HS::SC>>,
    ) -> Result<(StackingProof<HS::SC>, WhirProof<HS::SC>), ProverError>
    where
        HS: GpuHashScheme,
        TS: GpuFiatShamirTranscript<HS::SC>,
        HS::MerkleHash: MerkleTreeConstructor,
        HS::Digest: MerkleProofQueryDigest,
    {
        let params = self.params();
        let (stacking_proof, u_prisma, stacked_per_commit) =
            crate::stacked_reduction::prove_stacked_opening_reduction_gpu_with::<HS, TS>(
                self,
                transcript,
                mpk,
                ctx,
                common_main_pcs_data,
                &r,
                zk,
            )?;
        let (&u0, u_rest) = u_prisma.split_first().unwrap();
        let u_cube = u0
            .exp_powers_of_2()
            .take(params.l_skip)
            .chain(u_rest.iter().copied())
            .collect_vec();
        let whir_proof = prove_whir_opening_gpu::<HS, TS>(
            params,
            transcript,
            stacked_per_commit,
            &u_cube,
            &self.device_ctx,
        )?;
        Ok((stacking_proof, whir_proof))
    }
}

impl<HS: GpuHashScheme, TS: GpuFiatShamirTranscript<HS::SC>>
    OpeningProver<GenericGpuBackend<HS>, TS> for GpuDevice
where
    HS::MerkleHash: MerkleTreeConstructor,
    HS::Digest: MerkleProofQueryDigest,
{
    type OpeningProof = (StackingProof<HS::SC>, WhirProof<HS::SC>);
    /// The shared vector `r` where each trace matrix `T, T_{rot}` is opened at `r_{n_T}`.
    type OpeningPoints = Vec<EF>;
    type Error = ProverError;

    #[instrument(name = "prover.openings", skip_all, fields(phase = "prover"))]
    fn prove_openings(
        &self,
        transcript: &mut TS,
        mpk: &DeviceMultiStarkProvingKey<GenericGpuBackend<HS>>,
        ctx: ProvingContext<GenericGpuBackend<HS>>,
        common_main_pcs_data: StackedPcsDataGpu<F, HS::Digest>,
        r: Vec<EF>,
    ) -> Result<Self::OpeningProof, Self::Error> {
        let mut mem = MemTracker::start_and_reset_peak("prover.openings");
        let params = self.params();
        #[cfg(debug_assertions)]
        {
            let total_stacked_width: usize = std::iter::once(common_main_pcs_data.layout().width())
                .chain(ctx.per_trace.iter().flat_map(|(air_idx, air_ctx)| {
                    mpk.per_air[*air_idx]
                        .preprocessed_data
                        .iter()
                        .map(|committed| committed.data.layout().width())
                        .chain(
                            air_ctx
                                .cached_mains
                                .iter()
                                .map(|committed| committed.data.layout().width()),
                        )
                }))
                .sum();
            debug_assert!(
                total_stacked_width <= mpk.params.w_stack,
                "total stacked width across commits ({total_stacked_width}) exceeds w_stack ({})",
                mpk.params.w_stack
            );
        }
        let _ = params;
        let out = self.prove_openings_with::<HS, TS>(
            transcript,
            mpk,
            ctx,
            common_main_pcs_data,
            r,
            None,
        )?;
        mem.emit_metrics();
        mem.reset_peak();
        Ok(out)
    }
}

// ---------------------------------------------------------------------------------------------
// z0 fork, feature `zk` (M3.4-M3.6): the zero-knowledge proving steps on the GPU device. The
// coordinator samples all ZK randomness (`ZkProver`). Common main: the ZK stacked layout with
// reserved random rows and the ZK columns (mask table, R_1, R_2) in one salted commitment
// (`stacked_commit_zk`); ZK-GKR on the GPU (`zk_gkr`); the batch-constraint round 0 on the
// virtually blinded columns (`zk_blind`, `BlindParams` in the round-0 kernels); the stacked
// reduction and WHIR read the committed stacked matrix; the masks and the generic
// stacked-reduction terms are added on the host by `ZkProver` between the D2H copy and `observe`.
// ---------------------------------------------------------------------------------------------
#[cfg(feature = "zk")]
mod zk_device {
    use openvm_stark_backend::{
        prover::{DeviceMultiStarkProvingKey, ProvingContext, ZkProverDevice},
        zk::protocol::ZkProver,
    };

    use super::*;
    use crate::hash_scheme::DefaultHashScheme;

    type ZkSc = <DefaultHashScheme as GpuHashScheme>::SC;


    impl<TS: GpuFiatShamirTranscript<ZkSc>> ZkProverDevice<ZkSc, GenericGpuBackend<DefaultHashScheme>, TS>
        for GpuDevice
    {
        /// M3.5/M3.6 common-main commitment: reserved random rows per trace stacked column, then
        /// the ZK columns (mask table, `R_1`, `R_2`); salted tree (`stacked_commit_zk`).
        #[instrument(name = "prover.commit_zk", skip_all, fields(phase = "prover"))]
        fn zk_commit_main(
            &self,
            traces: &[&DeviceMatrix<F>],
            zk: &mut ZkProver<'_, ZkSc>,
        ) -> Result<(<DefaultHashScheme as GpuHashScheme>::Digest, StackedPcsDataGpu<F, <DefaultHashScheme as GpuHashScheme>::Digest>), ProverError> {
            use openvm_stark_backend::StarkProtocolConfig;
            let cfg = self.params();
            // the limb columns of the linked traces, read back once per trace
            zk.prepare_keccak(|t, cols| {
                use openvm_cuda_common::copy::MemCopyD2H;
                use openvm_stark_backend::prover::MatrixDimensions;
                let h = traces[t].height();
                let host = traces[t].to_host_on(&self.device_ctx).expect("linked trace to host");
                cols.iter().map(|&c| host[c * h..(c + 1) * h].to_vec()).collect()
            });
            let cols = zk.zk_columns();
            crate::stacked_pcs::stacked_commit_zk::<<DefaultHashScheme as GpuHashScheme>::MerkleHash>(
                cfg.l_skip,
                cfg.n_stack,
                cfg.log_blowup,
                cfg.k_whir(),
                traces,
                <ZkSc as StarkProtocolConfig>::MERKLE_SALT_ELEMS,
                &cols,
                zk.layout().reserve_rows,
                || zk.reserved_cell(),
                cfg.whir.leaf,
                &self.device_ctx,
            )
        }
        fn prove_rap_constraints_zk(
            &self,
            transcript: &mut TS,
            mpk: &DeviceMultiStarkProvingKey<GenericGpuBackend<DefaultHashScheme>>,
            ctx: &ProvingContext<GenericGpuBackend<DefaultHashScheme>>,
            _common_main_pcs_data: &StackedPcsDataGpu<F, <DefaultHashScheme as GpuHashScheme>::Digest>,
            zk: &mut ZkProver<'_, ZkSc>,
        ) -> Result<((GkrProof<ZkSc>, BatchConstraintProof<ZkSc>), Vec<EF>), ProverError> {
            let mem = MemTracker::start_and_reset_peak("prover.rap_constraints");
            let out = self.prove_rap_constraints_with::<DefaultHashScheme, TS>(
                transcript,
                mpk,
                ctx,
                Some(zk),
            )?;
            mem.emit_metrics();
            Ok(out)
        }

        fn prove_openings_zk(
            &self,
            transcript: &mut TS,
            mpk: &DeviceMultiStarkProvingKey<GenericGpuBackend<DefaultHashScheme>>,
            ctx: ProvingContext<GenericGpuBackend<DefaultHashScheme>>,
            common_main_pcs_data: StackedPcsDataGpu<F, <DefaultHashScheme as GpuHashScheme>::Digest>,
            r: Vec<EF>,
            zk: &mut ZkProver<'_, ZkSc>,
        ) -> Result<(StackingProof<ZkSc>, WhirProof<ZkSc>), ProverError> {
            let mut mem = MemTracker::start_and_reset_peak("prover.openings");
            let out = self.prove_openings_with::<DefaultHashScheme, TS>(
                transcript,
                mpk,
                ctx,
                common_main_pcs_data,
                r,
                Some(zk),
            )?;
            mem.emit_metrics();
            mem.reset_peak();
            Ok(out)
        }
    }
}