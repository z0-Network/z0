//! [CpuDevice] implementation: TraceCommitter, DeviceDataTransporter, MultiRapProver,
//! OpeningProver.

use getset::Getters;
use itertools::Itertools;
use openvm_stark_backend::{
    keygen::types::MultiStarkProvingKey,
    poly_common::Squarable,
    proof::{BatchConstraintProof, GkrProof, StackingProof, WhirProof},
    prover::{
        poly::Mle,
        stacked_pcs::{stacked_matrix, StackedPcsData},
        stacked_reduction::prove_stacked_opening_reduction_with,
        ColMajorMatrix, CommittedTraceData, DeviceDataTransporter, DeviceMultiStarkProvingKey,
        DeviceStarkProvingKey, MatrixDimensions, MultiRapProver, OpeningProver, ProverDevice,
        ProvingContext, StridedColMajorMatrixView, TraceCommitter,
    },
    FiatShamirTranscript, StarkProtocolConfig, SystemParams,
};
use p3_field::{ExtensionField, PrimeCharacteristicRing, TwoAdicField};
use p3_matrix::dense::RowMajorMatrix;
use p3_maybe_rayon::prelude::*;
use tracing::instrument;

use crate::{
    backend::CpuBackend,
    error::CpuProverError,
    merkle::CpuMerkleTree,
    pcs_data::CpuStackedPcsData,
    stacked_reduction::StackedReductionCpuNew,
    two_adic::DftTwiddles,
};

/// Row-major CPU prover device.
#[derive(Clone, Getters, derive_new::new)]
pub struct CpuDevice<SC> {
    #[getset(get = "pub")]
    config: SC,
}

impl<SC: StarkProtocolConfig> CpuDevice<SC> {
    pub fn params(&self) -> &SystemParams {
        self.config.params()
    }
}

impl<SC, TS> ProverDevice<CpuBackend<SC>, TS> for CpuDevice<SC>
where
    SC: StarkProtocolConfig,
    SC::F: Ord,
    SC::EF: TwoAdicField + ExtensionField<SC::F> + Ord,
    TS: FiatShamirTranscript<SC>,
{
    type Error = CpuProverError;
    type DeviceCtx = ();

    fn device_ctx(&self) -> &() {
        &()
    }
}

impl<SC: StarkProtocolConfig> TraceCommitter<CpuBackend<SC>> for CpuDevice<SC>
where
    SC::F: Ord,
{
    type Error = CpuProverError;

    #[instrument(level = "info", name = "trace_commit_cpu", skip_all)]
    fn commit(
        &self,
        traces: &[&RowMajorMatrix<SC::F>],
    ) -> Result<(SC::Digest, CpuStackedPcsData<SC::F, SC::Digest>), Self::Error> {
        // Convert row-major to col-major for stacking commitment
        let col_major_traces: Vec<ColMajorMatrix<SC::F>> = traces
            .iter()
            .map(|rm| ColMajorMatrix::from_row_major(rm))
            .collect();
        let col_major_refs: Vec<&ColMajorMatrix<SC::F>> = col_major_traces.iter().collect();

        let params = self.params();
        let (q_trace, layout) = stacked_matrix(params.l_skip, params.n_stack, &col_major_refs)?;
        drop(col_major_traces);
        let tree = crate::merkle::rs_commit_lean(
            self.config().hasher(),
            params.l_skip,
            params.log_blowup,
            &q_trace,
            1 << params.k_whir(),
            0,
            params.whir.leaf,
        )?;
        let root = tree.root()?;
        let data = CpuStackedPcsData::new(layout, q_trace, tree);
        Ok((root, data))
    }

    /// z0 fork: common main commitment with salted (hiding) leaves.
    #[cfg(feature = "hiding-merkle")]
    #[instrument(level = "info", name = "trace_commit_cpu_hiding", skip_all)]
    fn commit_hiding(
        &self,
        traces: &[&RowMajorMatrix<SC::F>],
    ) -> Result<(SC::Digest, CpuStackedPcsData<SC::F, SC::Digest>), Self::Error> {
        if SC::MERKLE_SALT_ELEMS == 0 {
            return Err(openvm_stark_backend::prover::error::StackedPcsError::HidingSaltEmpty.into());
        }
        let col_major_traces: Vec<ColMajorMatrix<SC::F>> = traces
            .iter()
            .map(|rm| ColMajorMatrix::from_row_major(rm))
            .collect();
        let col_major_refs: Vec<&ColMajorMatrix<SC::F>> = col_major_traces.iter().collect();

        let params = self.params();
        let (q_trace, layout) = stacked_matrix(params.l_skip, params.n_stack, &col_major_refs)?;
        drop(col_major_traces);
        let tree = crate::merkle::rs_commit_lean(
            self.config().hasher(),
            params.l_skip,
            params.log_blowup,
            &q_trace,
            1 << params.k_whir(),
            SC::MERKLE_SALT_ELEMS,
            params.whir.leaf,
        )?;
        let root = tree.root()?;
        let data = CpuStackedPcsData::new(layout, q_trace, tree);
        Ok((root, data))
    }
}

impl<SC, TS> MultiRapProver<CpuBackend<SC>, TS> for CpuDevice<SC>
where
    SC: StarkProtocolConfig,
    SC::EF: TwoAdicField + ExtensionField<SC::F>,
    TS: FiatShamirTranscript<SC>,
{
    type PartialProof = (GkrProof<SC>, BatchConstraintProof<SC>);
    type Artifacts = Vec<SC::EF>;

    type Error = CpuProverError;

    fn prove_rap_constraints(
        &self,
        transcript: &mut TS,
        mpk: &DeviceMultiStarkProvingKey<CpuBackend<SC>>,
        ctx: &ProvingContext<CpuBackend<SC>>,
        _common_main_pcs_data: &CpuStackedPcsData<SC::F, SC::Digest>,
    ) -> Result<((GkrProof<SC>, BatchConstraintProof<SC>), Vec<SC::EF>), Self::Error> {
        let (gkr_proof, batch_constraint_proof, r) =
            crate::logup_zerocheck::prove_zerocheck_and_logup::<SC, _>(transcript, mpk, ctx)?;
        Ok(((gkr_proof, batch_constraint_proof), r))
    }
}

impl<SC, TS> OpeningProver<CpuBackend<SC>, TS> for CpuDevice<SC>
where
    SC: StarkProtocolConfig,
    SC::F: Ord,
    SC::EF: TwoAdicField + ExtensionField<SC::F> + Ord,
    TS: FiatShamirTranscript<SC>,
{
    type OpeningProof = (StackingProof<SC>, WhirProof<SC>);
    type OpeningPoints = Vec<SC::EF>;

    type Error = CpuProverError;

    fn prove_openings(
        &self,
        transcript: &mut TS,
        mpk: &DeviceMultiStarkProvingKey<CpuBackend<SC>>,
        ctx: ProvingContext<CpuBackend<SC>>,
        common_main_pcs_data: CpuStackedPcsData<SC::F, SC::Digest>,
        r: Vec<SC::EF>,
    ) -> Result<(StackingProof<SC>, WhirProof<SC>), Self::Error> {
        self.prove_openings_with(transcript, mpk, ctx, common_main_pcs_data, r, None)
    }
}

impl<SC> CpuDevice<SC>
where
    SC: StarkProtocolConfig,
    SC::F: Ord,
    SC::EF: TwoAdicField + ExtensionField<SC::F> + Ord,
{
    /// z0 fork: [`OpeningProver::prove_openings`] with the optional ZK layer (feature `zk`).
    fn prove_openings_with<TS: FiatShamirTranscript<SC>>(
        &self,
        transcript: &mut TS,
        mpk: &DeviceMultiStarkProvingKey<CpuBackend<SC>>,
        ctx: ProvingContext<CpuBackend<SC>>,
        common_main_pcs_data: CpuStackedPcsData<SC::F, SC::Digest>,
        r: Vec<SC::EF>,
        zk: Option<&mut openvm_stark_backend::prover::ZkP<'_, SC>>,
    ) -> Result<(StackingProof<SC>, WhirProof<SC>), CpuProverError> {
        let params = self.params();

        #[cfg(not(feature = "shared-preprocessed"))]
        let pre_cached_pcs_data_per_commit: Vec<_> = ctx
            .per_trace
            .iter()
            .flat_map(|(air_idx, trace_ctx)| {
                mpk.per_air[*air_idx]
                    .preprocessed_data
                    .iter()
                    .chain(&trace_ctx.cached_mains)
                    .map(|cd| cd.data.clone())
            })
            .collect();
        // z0 fork, feature `shared-preprocessed` (M5): one shared preprocessed commitment (commit
        // 1, matrices in trace order), then the cached commitments in trace order.
        #[cfg(feature = "shared-preprocessed")]
        let pre_cached_pcs_data_per_commit: Vec<_> = {
            let with_prep = ctx
                .per_trace
                .iter()
                .filter(|(air_idx, _)| mpk.per_air[*air_idx].preprocessed_data.is_some())
                .count();
            let all_prep = mpk.per_air.iter().filter(|pk| pk.preprocessed_data.is_some()).count();
            assert_eq!(
                with_prep, all_prep,
                "shared-preprocessed: every AIR with a preprocessed trace must be present"
            );
            ctx.per_trace
                .iter()
                .find_map(|(air_idx, _)| mpk.per_air[*air_idx].preprocessed_data.as_ref())
                .map(|cd| cd.data.clone())
                .into_iter()
                .chain(
                    ctx.per_trace
                        .iter()
                        .flat_map(|(_, trace_ctx)| trace_ctx.cached_mains.iter().map(|cd| cd.data.clone())),
                )
                .collect()
        };

        let mut stacked_per_commit = vec![&common_main_pcs_data];
        for data in &pre_cached_pcs_data_per_commit {
            stacked_per_commit.push(data);
        }
        let present = ctx.per_trace.iter().map(|(air_idx, _)| &mpk.per_air[*air_idx].vk).collect_vec();
        let need_rot_per_commit = openvm_stark_backend::keygen::types::rot_columns_per_commit(&present);
        // the stacked matrices hold every column from here on
        drop(present);
        drop(ctx);
        let (stacking_proof, u_prisma) =
            prove_stacked_opening_reduction_with::<SC, _, _, _, StackedReductionCpuNew<SC>>(
                self,
                transcript,
                params.n_stack,
                stacked_per_commit,
                need_rot_per_commit,
                &r,
                zk,
            );

        let (&u0, u_rest) = u_prisma
            .split_first()
            .ok_or(openvm_stark_backend::prover::error::WhirProverError::UPrismaEmpty)?;
        let u_cube = u0
            .exp_powers_of_2()
            .take(params.l_skip)
            .chain(u_rest.iter().copied())
            .collect_vec();

        // Convert to col-major for WHIR
        let committed_mats = std::iter::once(&common_main_pcs_data)
            .chain(pre_cached_pcs_data_per_commit.iter().map(|d| d.as_ref()))
            .map(|d| (&d.matrix, &d.tree))
            .collect_vec();

        let whir_proof = crate::whir::prove_whir_opening_cpu::<SC, _>(
            transcript,
            self.config().hasher(),
            params.l_skip,
            params.log_blowup,
            &params.whir,
            &committed_mats,
            &u_cube,
        )?;
        Ok((stacking_proof, whir_proof))
    }
}

#[cfg(feature = "zk")]
impl<SC, TS> openvm_stark_backend::prover::ZkProverDevice<SC, CpuBackend<SC>, TS> for CpuDevice<SC>
where
    SC: StarkProtocolConfig,
    SC::F: Ord,
    SC::EF: TwoAdicField + ExtensionField<SC::F> + Ord,
    TS: FiatShamirTranscript<SC>,
{
    fn zk_commit_main(
        &self,
        traces: &[&RowMajorMatrix<SC::F>],
        zk: &mut openvm_stark_backend::zk::protocol::ZkProver<'_, SC>,
    ) -> Result<(SC::Digest, CpuStackedPcsData<SC::F, SC::Digest>), CpuProverError> {
        if SC::MERKLE_SALT_ELEMS == 0 {
            return Err(openvm_stark_backend::prover::error::StackedPcsError::HidingSaltEmpty.into());
        }
        let col_major_traces: Vec<ColMajorMatrix<SC::F>> =
            traces.iter().map(|rm| ColMajorMatrix::from_row_major(rm)).collect();
        let col_major_refs: Vec<&ColMajorMatrix<SC::F>> = col_major_traces.iter().collect();
        let params = self.params();
        zk.prepare_keccak(|t, cols| cols.iter().map(|&c| col_major_traces[t].column(c).to_vec()).collect());
        let cols = zk.zk_columns();
        let (q_trace, layout) = openvm_stark_backend::prover::stacked_pcs::stacked_matrix_zk(
            params.l_skip,
            params.n_stack,
            &col_major_refs,
            &cols,
            zk.layout().reserve_rows,
            || zk.reserved_cell(),
        )?;
        drop(col_major_traces);
        let tree = crate::merkle::rs_commit_lean(
            self.config().hasher(),
            params.l_skip,
            params.log_blowup,
            &q_trace,
            1 << params.k_whir(),
            SC::MERKLE_SALT_ELEMS,
            params.whir.leaf,
        )?;
        let root = tree.root()?;
        Ok((root, CpuStackedPcsData::new(layout, q_trace, tree)))
    }

    fn prove_rap_constraints_zk(
        &self,
        transcript: &mut TS,
        mpk: &DeviceMultiStarkProvingKey<CpuBackend<SC>>,
        ctx: &ProvingContext<CpuBackend<SC>>,
        _common_main_pcs_data: &CpuStackedPcsData<SC::F, SC::Digest>,
        zk: &mut openvm_stark_backend::zk::protocol::ZkProver<'_, SC>,
    ) -> Result<((GkrProof<SC>, BatchConstraintProof<SC>), Vec<SC::EF>), CpuProverError> {
        let (gkr_proof, batch_constraint_proof, r) =
            crate::logup_zerocheck::prove_zerocheck_and_logup_with::<SC, _>(
                transcript,
                mpk,
                ctx,
                Some(zk),
            )?;
        Ok(((gkr_proof, batch_constraint_proof), r))
    }

    fn prove_openings_zk(
        &self,
        transcript: &mut TS,
        mpk: &DeviceMultiStarkProvingKey<CpuBackend<SC>>,
        ctx: ProvingContext<CpuBackend<SC>>,
        common_main_pcs_data: CpuStackedPcsData<SC::F, SC::Digest>,
        r: Vec<SC::EF>,
        zk: &mut openvm_stark_backend::zk::protocol::ZkProver<'_, SC>,
    ) -> Result<(StackingProof<SC>, WhirProof<SC>), CpuProverError> {
        self.prove_openings_with(transcript, mpk, ctx, common_main_pcs_data, r, Some(zk))
    }
}

impl<SC: StarkProtocolConfig> DeviceDataTransporter<SC, CpuBackend<SC>> for CpuDevice<SC> {
    fn transport_pk_to_device(
        &self,
        mpk: &MultiStarkProvingKey<SC>,
    ) -> DeviceMultiStarkProvingKey<CpuBackend<SC>> {
        // z0 fork, feature `shared-preprocessed`: AIRs share one host commitment; convert it once.
        let mut converted: Vec<(
            *const openvm_stark_backend::prover::stacked_pcs::StackedPcsData<SC::F, SC::Digest>,
            std::sync::Arc<CpuStackedPcsData<SC::F, SC::Digest>>,
        )> = Vec::new();
        let per_air = mpk
            .per_air
            .iter()
            .map(|pk| {
                let preprocessed_data = pk.preprocessed_data.as_ref().map(|d| {
                    let idx = pk.vk.preprocessed_data.as_ref().map_or(0, |v| v.mat_index());
                    let view: StridedColMajorMatrixView<'_, SC::F> = d.mat_view(idx).into();
                    let trace = view.to_row_major_matrix();
                    let key = std::sync::Arc::as_ptr(d);
                    let data = match converted.iter().find(|(k, _)| *k == key) {
                        Some((_, data)) => data.clone(),
                        None => {
                            let data = std::sync::Arc::new(stacked_pcs_data_to_cpu::<SC>(d));
                            converted.push((key, data.clone()));
                            data
                        }
                    };
                    CommittedTraceData {
                        commitment: d.commit().unwrap(),
                        trace,
                        data,
                    }
                });
                DeviceStarkProvingKey {
                    air_name: pk.air_name.clone(),
                    vk: pk.vk.clone(),
                    preprocessed_data,
                    other_data: (),
                }
            })
            .collect();
        #[allow(unused_mut)]
        let mut d = DeviceMultiStarkProvingKey::new(
            per_air,
            mpk.trace_height_constraints.clone(),
            mpk.max_constraint_degree,
            mpk.params.clone(),
            mpk.vk_pre_hash,
        );
        #[cfg(feature = "keccak-gkr")]
        {
            d.keccak = mpk.keccak.clone();
        }
        d
    }

    fn transport_matrix_to_device(&self, matrix: &ColMajorMatrix<SC::F>) -> RowMajorMatrix<SC::F> {
        let view: StridedColMajorMatrixView<'_, SC::F> = matrix.as_view().into();
        view.to_row_major_matrix()
    }

    fn transport_pcs_data_to_device(
        &self,
        pcs_data: &StackedPcsData<SC::F, SC::Digest>,
    ) -> CpuStackedPcsData<SC::F, SC::Digest> {
        stacked_pcs_data_to_cpu::<SC>(pcs_data)
    }

    fn transport_matrix_from_device_to_host(
        &self,
        matrix: &RowMajorMatrix<SC::F>,
    ) -> ColMajorMatrix<SC::F> {
        ColMajorMatrix::from_row_major(matrix)
    }
}

/// Convert stark-backend's `StackedPcsData` (ColMajor backing) to cpu-backend's
/// `CpuStackedPcsData` (RowMajor backing). The eval matrix is cloned as-is (ColMajor),
/// while the Merkle tree's backing matrix is transposed to RowMajor.
fn stacked_pcs_data_to_cpu<SC: StarkProtocolConfig>(
    pcs_data: &StackedPcsData<SC::F, SC::Digest>,
) -> CpuStackedPcsData<SC::F, SC::Digest> {
    let cm_backing = pcs_data.tree.backing_matrix();
    let height = cm_backing.height();
    let width = cm_backing.width();
    // Transpose ColMajor backing → RowMajor backing
    let mut rm_values = SC::F::zero_vec(height * width);
    rm_values
        .par_chunks_exact_mut(width)
        .enumerate()
        .for_each(|(i, row)| {
            for j in 0..width {
                row[j] = cm_backing.values[j * height + i];
            }
        });
    let rm_backing = RowMajorMatrix::new(rm_values, width);
    let cpu_tree = unsafe {
        CpuMerkleTree::from_raw_parts(
            rm_backing,
            pcs_data.tree.digest_layers().clone(),
            pcs_data.tree.rows_per_query(),
        )
    };
    CpuStackedPcsData::new(pcs_data.layout.clone(), pcs_data.matrix.clone(), cpu_tree)
}

/// In-place PLE evaluation-to-coefficient conversion.
/// Uses inline DIF iDFT with reusable twiddle factors to eliminate the per-chunk allocation
/// overhead of the shared `eval_to_coeff_rs_message`.
pub(crate) fn eval_to_coeff_cpu<F: TwoAdicField>(evals: &[F], twiddles: &DftTwiddles<F>) -> Vec<F> {
    let chunk_len = twiddles.size();
    let mut buf = evals.to_vec();

    // Phase 1: In-place DIF iDFT on each chunk.
    for chunk in buf.chunks_exact_mut(chunk_len) {
        twiddles.idft_inplace(chunk);
    }

    // Phase 2: Convert MLE coefficients to evaluations in-place.
    buf.par_chunks_exact_mut(chunk_len)
        .for_each(Mle::coeffs_to_evals_inplace);

    buf
}
