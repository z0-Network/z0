use std::cmp::{max, Reverse};

use itertools::{izip, Itertools};
use thiserror::Error;

use crate::{
    calculate_n_logup, keygen::types::MultiStarkVerifyingKey0, proof::{Proof, StackingProof, WhirProof},
    prover::stacked_pcs::StackedLayout, StarkProtocolConfig, SystemParams,
};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProofShapeError {
    #[error("Invalid VData: {0}")]
    InvalidVData(ProofShapeVDataError),
    /// z0 fork, feature `shared-preprocessed`: an AIR with a preprocessed trace is absent.
    #[cfg(feature = "shared-preprocessed")]
    #[error("shared preprocessed commitment: every AIR with a preprocessed trace must be present")]
    SharedPreprocessedAirAbsent,
    #[error("Invalid GkrProof shape: {0}")]
    InvalidGkrProofShape(GkrProofShapeError),
    #[error("Invalid BatchConstraintProof shape: {0}")]
    InvalidBatchConstraintProofShape(BatchProofShapeError),
    #[error("Invalid StackingProof shape: {0}")]
    InvalidStackingProofShape(StackingProofShapeError),
    #[error("Invalid WhirProof shape: {0}")]
    InvalidWhirProofShape(WhirProofShapeError),
    /// z0 fork (feature `zk`): the trace heights do not fit the ZK common-main layout.
    #[cfg(feature = "zk")]
    #[error("ZK layout: {0}")]
    ZkLayout(String),
}

impl ProofShapeError {
    fn invalid_vdata<T>(err: ProofShapeVDataError) -> Result<T, Self> {
        Err(Self::InvalidVData(err))
    }

    fn invalid_gkr<T>(err: GkrProofShapeError) -> Result<T, Self> {
        Err(Self::InvalidGkrProofShape(err))
    }

    fn invalid_batch_constraint<T>(err: BatchProofShapeError) -> Result<T, Self> {
        Err(Self::InvalidBatchConstraintProofShape(err))
    }

    fn invalid_stacking<T>(err: StackingProofShapeError) -> Result<T, Self> {
        Err(Self::InvalidStackingProofShape(err))
    }

    fn invalid_whir<T>(err: WhirProofShapeError) -> Result<T, Self> {
        Err(Self::InvalidWhirProofShape(err))
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProofShapeVDataError {
    #[error("Proof trace_vdata length ({len}) does not match number of AIRs ({num_airs})")]
    InvalidVDataLength { len: usize, num_airs: usize },
    #[error("Proof public_values length ({len}) does not match number of AIRs ({num_airs})")]
    InvalidPublicValuesLength { len: usize, num_airs: usize },
    #[error("AIR {air_idx} is required, but trace_vdata[{air_idx}] is None")]
    RequiredAirNoVData { air_idx: usize },
    #[error("AIR {air_idx} has no TraceVData, but a non-zero amount of public values")]
    PublicValuesNoVData { air_idx: usize },
    #[error(
        "TraceVata for AIR {air_idx} should have {expected} cached commitments, but has {actual}"
    )]
    InvalidCachedCommitments {
        air_idx: usize,
        expected: usize,
        actual: usize,
    },
    #[error("AIR {air_idx} should have log_height <= {}, but has {actual} (l_skip = {l_skip}, n_stack = {n_stack}", l_skip + n_stack)]
    LogHeightOutOfBounds {
        air_idx: usize,
        l_skip: usize,
        n_stack: usize,
        actual: usize,
    },
    #[error("AIR {air_idx} should have {expected} public values, but has {actual}")]
    InvalidPublicValues {
        air_idx: usize,
        expected: usize,
        actual: usize,
    },
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum GkrProofShapeError {
    #[error(
        "claims_per_layer should have num_gkr_rounds = {expected} claims, but it has {actual}"
    )]
    InvalidClaimsPerLayer { expected: usize, actual: usize },
    #[error(
        "sumcheck_polys should have num_gkr_rounds.saturating_sub(1) = {expected} polynomials, but it has {actual}"
    )]
    InvalidSumcheckPolys { expected: usize, actual: usize },
    #[error(
        "Sumcheck polynomial for round {round} should have {expected} evaluations, but it has {actual}"
    )]
    InvalidSumcheckPolyEvals {
        round: usize,
        expected: usize,
        actual: usize,
    },
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BatchProofShapeError {
    #[error("numerator_term_per_air should have num_airs = {expected} terms, but it has {actual}")]
    InvalidNumeratorTerms { expected: usize, actual: usize },
    #[error(
        "denominator_term_per_air should have num_airs = {expected} terms, but it has {actual}"
    )]
    InvalidDenominatorTerms { expected: usize, actual: usize },
    #[error(
        "univariate_round_coeffs should have (max_constraint_degree + 1) * (2^l_skip - 1) + 1 = {expected} coefficients, but it has {actual}"
    )]
    InvalidUnivariateRoundCoeffs { expected: usize, actual: usize },
    #[error(
        "sumcheck_round_polys should have n_global = {expected} polynomials, but it has {actual}"
    )]
    InvalidSumcheckRoundPolys { expected: usize, actual: usize },
    #[error(
        "column_openings should have num_airs = {expected} sets of openings, but it has {actual}"
    )]
    InvalidColumnOpeningsAirs { expected: usize, actual: usize },
    #[error(
        "sumcheck_round_polys[{round}] should have degree = {expected} evaluations, but it has {actual}"
    )]
    InvalidSumcheckRoundPolyEvals {
        round: usize,
        expected: usize,
        actual: usize,
    },
    #[error(
        "AIR {air_idx} has {expected} parts, but there are {actual} sets of per-part column openings"
    )]
    InvalidColumnOpeningsPerAir {
        air_idx: usize,
        expected: usize,
        actual: usize,
    },
    #[error(
        "There should be {expected} column opening pairs for AIR {air_idx}'s main trace, but instead there are {actual}"
    )]
    InvalidColumnOpeningsPerAirMain {
        air_idx: usize,
        expected: usize,
        actual: usize,
    },
    #[error(
        "There should be {expected} column opening pairs for AIR {air_idx}'s preprocessed trace, but instead there are {actual}"
    )]
    InvalidColumnOpeningsPerAirPreprocessed {
        air_idx: usize,
        expected: usize,
        actual: usize,
    },
    #[error(
        "There should be {expected} column opening pairs for AIR {air_idx}'s cached trace {cached_idx}, but instead there are {actual}"
    )]
    InvalidColumnOpeningsPerAirCached {
        air_idx: usize,
        cached_idx: usize,
        expected: usize,
        actual: usize,
    },
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum StackingProofShapeError {
    #[error(
        "univariate_round_coeffs should have 2 * ((1 << mvk.params.l_skip) - 1) + 1 = {expected} coefficients, but it has {actual}"
    )]
    InvalidUnivariateRoundCoeffs { expected: usize, actual: usize },
    #[error(
        "sumcheck_round_polys should have n_stack = {expected} polynomials, but it has {actual}"
    )]
    InvalidSumcheckRoundPolys { expected: usize, actual: usize },
    #[error(
        "There should be {expected} sets of per-commit stacking openings, but instead there are {actual}"
    )]
    InvalidStackOpenings { expected: usize, actual: usize },
    #[error(
        "Stacked matrix {commit_idx} should have {expected} stacking openings, but instead there are {actual}"
    )]
    InvalidStackOpeningsPerMatrix {
        commit_idx: usize,
        expected: usize,
        actual: usize,
    },
    #[error("Total stacked width across commits ({actual}) exceeds w_stack ({w_stack})")]
    TotalStackedWidthOutOfBounds { w_stack: usize, actual: usize },
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WhirProofShapeError {
    #[error(
        "whir_sumcheck_polys should have num_whir_sumcheck_rounds = {expected} polynomials, but it has {actual}"
    )]
    InvalidSumcheckPolys { expected: usize, actual: usize },
    #[error("final_poly should have len = {expected}, but it has {actual}")]
    InvalidFinalPolyLen { expected: usize, actual: usize },
    #[error(
        "There should be num_whir_rounds = {expected} codeword commits, but there are {actual}"
    )]
    InvalidCodewordCommits { expected: usize, actual: usize },
    #[error(
        "There should be num_whir_rounds = {expected} out-of-domain values, but there are {actual}"
    )]
    InvalidOodValues { expected: usize, actual: usize },
    #[error(
        "There should be num_whir_sumcheck_rounds = {expected} folding PoW witnesses, but there are {actual}"
    )]
    InvalidFoldingPowWitnesses { expected: usize, actual: usize },
    #[error(
        "There should be num_whir_rounds = {expected} query phase PoW witnesses, but there are {actual}"
    )]
    InvalidQueryPhasePowWitnesses { expected: usize, actual: usize },
    #[error(
        "There should be num_commits = {expected} sets of initial round opened rows, but there are {actual}"
    )]
    InvalidInitialRoundOpenedRows { expected: usize, actual: usize },
    #[error(
        "There should be num_commits = {expected} sets of initial round merkle proofs, but there are {actual}"
    )]
    InvalidInitialRoundMerkleProofs { expected: usize, actual: usize },
    #[error(
        "There should be num_whir_rounds = {expected} sets of non-initial round opened rows, but there are {actual}"
    )]
    InvalidCodewordOpenedRows { expected: usize, actual: usize },
    #[error(
        "There should be num_whir_rounds = {expected} sets of non-initial round merkle proofs, but there are {actual}"
    )]
    InvalidCodewordMerkleProofs { expected: usize, actual: usize },
    #[error(
        "There should be num_whir_queries = {expected} initial round opened rows for commit {commit_idx}, but there are {actual}"
    )]
    InvalidInitialRoundOpenedRowsQueries {
        commit_idx: usize,
        expected: usize,
        actual: usize,
    },
    #[error(
        "There should be num_whir_queries = {expected} initial round merkle proofs for commit {commit_idx}, but there are {actual}"
    )]
    InvalidInitialRoundMerkleProofsQueries {
        commit_idx: usize,
        expected: usize,
        actual: usize,
    },
    #[error(
        "Initial round opened row {opened_idx} for commit {commit_idx} should have length {expected}, but it has length {actual}"
    )]
    InvalidInitialRoundOpenedRowK {
        opened_idx: usize,
        commit_idx: usize,
        expected: usize,
        actual: usize,
    },
    #[error(
        "Initial round opened row {row_idx} for commit {commit_idx} should have width {expected}, but it has width {actual}"
    )]
    InvalidInitialRoundOpenedRowWidth {
        row_idx: usize,
        commit_idx: usize,
        expected: usize,
        actual: usize,
    },
    #[error(
        "Initial round merkle proof {opened_idx} for commit {commit_idx} should have depth {expected}, but it has depth {actual}"
    )]
    InvalidInitialRoundMerkleProofDepth {
        opened_idx: usize,
        commit_idx: usize,
        expected: usize,
        actual: usize,
    },
    #[error(
        "There should be num_whir_queries = {expected} round {round} opened rows, but there are {actual}"
    )]
    InvalidCodewordOpenedRowsQueries {
        round: usize,
        expected: usize,
        actual: usize,
    },
    #[error(
        "There should be num_whir_queries = {expected} round {round} merkle proofs, but there are {actual}"
    )]
    InvalidCodewordMerkleProofsQueries {
        round: usize,
        expected: usize,
        actual: usize,
    },
    #[error(
        "Round {round} opened row {opened_idx} should have length {expected}, but it has length {actual}"
    )]
    InvalidCodewordOpenedValues {
        round: usize,
        opened_idx: usize,
        expected: usize,
        actual: usize,
    },
    #[error(
        "Round {round} merkle proof {opened_idx} should have depth {expected}, but it has depth {actual}"
    )]
    InvalidCodewordMerkleProofDepth {
        round: usize,
        opened_idx: usize,
        expected: usize,
        actual: usize,
    },
    /// z0 fork: salt vector of the wrong shape.
    #[cfg(feature = "hiding-merkle")]
    #[error("salt shape mismatch at {location}: expected {expected}, got {actual}")]
    InvalidSalts {
        location: &'static str,
        expected: usize,
        actual: usize,
    },
}

#[tracing::instrument(level = "debug", skip_all)]
pub fn verify_proof_shape<SC: StarkProtocolConfig>(
    mvk: &MultiStarkVerifyingKey0<SC>,
    proof: &Proof<SC>,
) -> Result<Vec<StackedLayout>, ProofShapeError> {
    // TRACE HEIGHTS AND PUBLIC VALUES
    let num_airs = mvk.per_air.len();
    let l_skip = mvk.params.l_skip;

    if proof.trace_vdata.len() != num_airs {
        return ProofShapeError::invalid_vdata(ProofShapeVDataError::InvalidVDataLength {
            len: proof.trace_vdata.len(),
            num_airs,
        });
    } else if proof.public_values.len() != num_airs {
        return ProofShapeError::invalid_vdata(ProofShapeVDataError::InvalidPublicValuesLength {
            len: proof.public_values.len(),
            num_airs,
        });
    }

    for (air_idx, (vk, vdata, pvs)) in
        izip!(&mvk.per_air, &proof.trace_vdata, &proof.public_values).enumerate()
    {
        if vdata.is_none() {
            if vk.is_required {
                return ProofShapeError::invalid_vdata(ProofShapeVDataError::RequiredAirNoVData {
                    air_idx,
                });
            } else if !pvs.is_empty() {
                return ProofShapeError::invalid_vdata(ProofShapeVDataError::PublicValuesNoVData {
                    air_idx,
                });
            }
        } else {
            let vdata = vdata.as_ref().unwrap();
            if vdata.cached_commitments.len() != vk.num_cached_mains() {
                return ProofShapeError::invalid_vdata(
                    ProofShapeVDataError::InvalidCachedCommitments {
                        air_idx,
                        expected: vk.num_cached_mains(),
                        actual: vdata.cached_commitments.len(),
                    },
                );
            } else if vdata.log_height > l_skip + mvk.params.n_stack {
                return ProofShapeError::invalid_vdata(
                    ProofShapeVDataError::LogHeightOutOfBounds {
                        air_idx,
                        l_skip,
                        n_stack: mvk.params.n_stack,
                        actual: vdata.log_height,
                    },
                );
            } else if vk.params.num_public_values != pvs.len() {
                return ProofShapeError::invalid_vdata(ProofShapeVDataError::InvalidPublicValues {
                    air_idx,
                    expected: vk.params.num_public_values,
                    actual: pvs.len(),
                });
            }
        }
    }

    let per_trace = mvk
        .per_air
        .iter()
        .zip(&proof.trace_vdata)
        .enumerate()
        .filter_map(|(air_idx, (vk, vdata))| vdata.as_ref().map(|vdata| (air_idx, vk, vdata)))
        .sorted_by_key(|(_, _, vdata)| Reverse(vdata.log_height))
        .collect_vec();
    let num_airs_present = per_trace.len();

    // GKR PROOF SHAPE
    let total_interactions = per_trace.iter().fold(0u64, |acc, (_, vk, vdata)| {
        acc + ((vk.num_interactions() as u64) << max(vdata.log_height, l_skip))
    });
    let n_logup = calculate_n_logup(l_skip, total_interactions);
    let num_gkr_rounds = if total_interactions == 0 {
        0
    } else {
        l_skip + n_logup
    };
    // z0 fork, feature `zk`: the GKR layers live in the ZK section (one masked step per layer);
    // the plain GKR claim and sumcheck lists must be empty.
    // Plain parameters: the ZK section must be empty.
    #[cfg(feature = "zk")]
    if mvk.params.plain && proof.zk != crate::zk::protocol::ZkProofData::empty_for_experimental() {
        return Err(ProofShapeError::ZkLayout("plain proof with a ZK section".into()));
    }
    #[cfg(feature = "zk")]
    let num_gkr_rounds = if mvk.params.plain {
        num_gkr_rounds
    } else {
        if proof.zk.gkr_steps.len() != num_gkr_rounds {
            return ProofShapeError::invalid_gkr(GkrProofShapeError::InvalidClaimsPerLayer {
                expected: num_gkr_rounds,
                actual: proof.zk.gkr_steps.len(),
            });
        }
        0
    };

    if proof.gkr_proof.claims_per_layer.len() != num_gkr_rounds {
        return ProofShapeError::invalid_gkr(GkrProofShapeError::InvalidClaimsPerLayer {
            expected: num_gkr_rounds,
            actual: proof.gkr_proof.claims_per_layer.len(),
        });
    } else if proof.gkr_proof.sumcheck_polys.len() != num_gkr_rounds.saturating_sub(1) {
        return ProofShapeError::invalid_gkr(GkrProofShapeError::InvalidSumcheckPolys {
            expected: num_gkr_rounds.saturating_sub(1),
            actual: proof.gkr_proof.sumcheck_polys.len(),
        });
    }

    for (i, poly) in proof.gkr_proof.sumcheck_polys.iter().enumerate() {
        if poly.len() != i + 1 {
            return ProofShapeError::invalid_gkr(GkrProofShapeError::InvalidSumcheckPolyEvals {
                round: i + 1,
                expected: i + 1,
                actual: poly.len(),
            });
        }
    }

    // BATCH CONSTRAINTS PROOF SHAPE
    let batch_proof = &proof.batch_constraint_proof;

    let n_max = per_trace[0].2.log_height.saturating_sub(l_skip);

    let s_0_deg = (mvk.max_constraint_degree() + 1) * ((1 << l_skip) - 1);
    // z0 fork, feature `zk` (M3.5): blinded columns raise the univariate degree by `D * D_EF`.
    #[cfg(feature = "zk")]
    let s_0_deg = if mvk.params.plain { s_0_deg } else { s_0_deg + mvk.max_constraint_degree() * SC::D_EF };
    if batch_proof.numerator_term_per_air.len() != num_airs_present {
        return ProofShapeError::invalid_batch_constraint(
            BatchProofShapeError::InvalidNumeratorTerms {
                expected: num_airs_present,
                actual: batch_proof.numerator_term_per_air.len(),
            },
        );
    } else if batch_proof.denominator_term_per_air.len() != num_airs_present {
        return ProofShapeError::invalid_batch_constraint(
            BatchProofShapeError::InvalidDenominatorTerms {
                expected: num_airs_present,
                actual: batch_proof.denominator_term_per_air.len(),
            },
        );
    } else if batch_proof.univariate_round_coeffs.len() != s_0_deg + 1 {
        return ProofShapeError::invalid_batch_constraint(
            BatchProofShapeError::InvalidUnivariateRoundCoeffs {
                expected: s_0_deg + 1,
                actual: batch_proof.univariate_round_coeffs.len(),
            },
        );
    } else if batch_proof.sumcheck_round_polys.len() != n_max {
        return ProofShapeError::invalid_batch_constraint(
            BatchProofShapeError::InvalidSumcheckRoundPolys {
                expected: n_max,
                actual: batch_proof.sumcheck_round_polys.len(),
            },
        );
    } else if batch_proof.column_openings.len() != num_airs_present {
        return ProofShapeError::invalid_batch_constraint(
            BatchProofShapeError::InvalidColumnOpeningsAirs {
                expected: num_airs_present,
                actual: batch_proof.column_openings.len(),
            },
        );
    }

    for (i, evals) in batch_proof.sumcheck_round_polys.iter().enumerate() {
        if evals.len() != mvk.max_constraint_degree() + 1 {
            return ProofShapeError::invalid_batch_constraint(
                BatchProofShapeError::InvalidSumcheckRoundPolyEvals {
                    round: i,
                    expected: mvk.max_constraint_degree() + 1,
                    actual: evals.len(),
                },
            );
        }
    }

    for (part_openings, &(air_idx, vk, _)) in batch_proof.column_openings.iter().zip(&per_trace) {
        // one opening per column, and one more for each column read on the next row
        let rot = vk.rot_columns();
        let sent = |p: usize| rot.get(p).map_or(usize::MAX, |r| r.len() + r.iter().filter(|&&x| x).count());
        if part_openings.len() != vk.num_parts() {
            return ProofShapeError::invalid_batch_constraint(
                BatchProofShapeError::InvalidColumnOpeningsPerAir {
                    air_idx,
                    expected: vk.num_parts(),
                    actual: part_openings.len(),
                },
            );
        } else if part_openings[0].len() != sent(0) {
            return ProofShapeError::invalid_batch_constraint(
                BatchProofShapeError::InvalidColumnOpeningsPerAirMain {
                    air_idx,
                    expected: sent(0),
                    actual: part_openings[0].len(),
                },
            );
        } else if vk.params.width.preprocessed.is_some() {
            if part_openings[1].len() != sent(1) {
                return ProofShapeError::invalid_batch_constraint(
                    BatchProofShapeError::InvalidColumnOpeningsPerAirPreprocessed {
                        air_idx,
                        expected: sent(1),
                        actual: part_openings[1].len(),
                    },
                );
            }
        }

        let first_cached = 1 + (vk.preprocessed_data.is_some() as usize);
        let cached_openings = &part_openings[first_cached..];
        for (cached_idx, col_opening) in cached_openings.iter().take(vk.params.width.cached_mains.len()).enumerate() {
            if col_opening.len() != sent(first_cached + cached_idx) {
                return ProofShapeError::invalid_batch_constraint(
                    BatchProofShapeError::InvalidColumnOpeningsPerAirCached {
                        air_idx,
                        cached_idx,
                        expected: sent(first_cached + cached_idx),
                        actual: col_opening.len(),
                    },
                );
            }
        }
    }

    // Preserve legacy ordering: stacking round shapes precede layout construction.
    verify_pcs_shape_head(&mvk.params, &proof.stacking_proof)?;

    let plain_layout = || {
        StackedLayout::new(
            l_skip,
            mvk.params.n_stack + l_skip,
            per_trace
                .iter()
                .map(|(_, vk, vdata)| (vk.params.width.common_main, vdata.log_height))
                .collect_vec(),
        )
        .unwrap()
    };
    #[cfg(not(feature = "zk"))]
    let common_main_layout = plain_layout();
    // z0 fork, feature `zk`: reserved blocks and the ZK columns (M3.5/M3.6).
    #[cfg(feature = "zk")]
    let common_main_layout = if mvk.params.plain {
        plain_layout()
    } else {
        let zk_layout = crate::decode::zk_layout_from_preamble(mvk, &proof.trace_vdata);
        StackedLayout::new_zk(
            l_skip,
            mvk.params.n_stack + l_skip,
            per_trace
                .iter()
                .map(|(_, vk, vdata)| (vk.params.width.common_main, vdata.log_height))
                .collect_vec(),
            zk_layout.zk_cols(),
            zk_layout.reserve_rows,
        )
        .map_err(|e| ProofShapeError::ZkLayout(e.to_string()))?
    };

    // z0 fork, feature `shared-preprocessed` (M5): one layout for the shared preprocessed
    // commitment (all AIRs with a preprocessed trace, which must all be present), then cached.
    #[cfg(feature = "shared-preprocessed")]
    let shared_prep_layout = {
        let all_prep = mvk.per_air.iter().filter(|vk| vk.preprocessed_data.is_some()).count();
        let present: Vec<(usize, usize)> = per_trace
            .iter()
            .filter_map(|(_, vk, vdata)| vk.params.width.preprocessed.map(|w| (w, vdata.log_height)))
            .collect();
        if present.len() != all_prep {
            return Err(ProofShapeError::SharedPreprocessedAirAbsent);
        }
        (!present.is_empty())
            .then(|| StackedLayout::new(l_skip, mvk.params.n_stack + l_skip, present).unwrap())
    };
    #[cfg(not(feature = "shared-preprocessed"))]
    let shared_prep_layout: Option<StackedLayout> = None;
    let other_layouts = per_trace
        .iter()
        .flat_map(|(_, vk, vdata)| {
            #[cfg(feature = "shared-preprocessed")]
            let prep: Option<&usize> = None;
            #[cfg(not(feature = "shared-preprocessed"))]
            let prep = vk.params.width.preprocessed.as_ref();
            prep.into_iter()
                .chain(&vk.params.width.cached_mains)
                .copied()
                .map(|width| (width, vdata.log_height))
                .collect_vec()
        })
        .map(|sorted| {
            StackedLayout::new(l_skip, mvk.params.n_stack + l_skip, vec![sorted]).unwrap()
        })
        .collect_vec();

    // layouts.len() is the total number of commitments, which is always >= 1. The total number is
    // NOT determined from the vkey because it depends on which traces are present.
    let layouts = [common_main_layout]
        .into_iter()
        .chain(shared_prep_layout)
        .chain(other_layouts)
        .collect_vec();

    // z0 fork, feature `zk`: `w_stack` bounds the trace columns; the ZK columns come on top.
    #[cfg(feature = "zk")]
    let zk_params = if mvk.params.plain {
        mvk.params.clone()
    } else {
        let mut p = mvk.params.clone();
        p.w_stack += crate::decode::zk_layout_from_preamble(mvk, &proof.trace_vdata).zk_cols();
        p
    };
    #[cfg(not(feature = "zk"))]
    let zk_params = mvk.params.clone();
    verify_pcs_shape_tail::<SC>(
        &zk_params, &layouts, &proof.stacking_proof, &proof.whir_proof,
        NativePcsInitialSaltPolicy::LegacyMainAndPublic,
    )?;
    Ok(layouts)
}

/// Initial commitment classes are selected by trusted native callers, never by proof data.
/// Codeword salts always retain the existing native policy.
#[derive(Clone, Copy)]
pub(crate) enum NativePcsInitialSaltPolicy {
    LegacyMainAndPublic,
    AllPublic,
}

/// Original stacking round checks, kept before legacy layout construction.
pub(crate) fn verify_pcs_shape_head<SC: StarkProtocolConfig>(
    params: &SystemParams,
    stacking_proof: &StackingProof<SC>,
) -> Result<(), ProofShapeError> {
    let l_skip = params.l_skip;
    // STACKING PROOF SHAPE

    let s_0_deg = 2 * ((1 << l_skip) - 1);
    if stacking_proof.univariate_round_coeffs.len() != s_0_deg + 1 {
        return ProofShapeError::invalid_stacking(
            StackingProofShapeError::InvalidUnivariateRoundCoeffs {
                expected: s_0_deg + 1,
                actual: stacking_proof.univariate_round_coeffs.len(),
            },
        );
    } else if stacking_proof.sumcheck_round_polys.len() != params.n_stack {
        return ProofShapeError::invalid_stacking(
            StackingProofShapeError::InvalidSumcheckRoundPolys {
                expected: params.n_stack,
                actual: stacking_proof.sumcheck_round_polys.len(),
            },
        );
    }

    Ok(())
}

/// Original native stacking/WHIR shape checks with caller-selected trusted initial classes.
/// Layouts and their roles must be derived by the caller, not read from the peer proof.
pub(crate) fn verify_pcs_shape_tail<SC: StarkProtocolConfig>(
    params: &SystemParams,
    layouts: &[StackedLayout],
    stacking_proof: &StackingProof<SC>,
    whir_proof: &WhirProof<SC>,
    initial_policy: NativePcsInitialSaltPolicy,
) -> Result<(), ProofShapeError> {
    // In ordinary builds the type still makes the trusted class choice explicit.
    let _ = initial_policy;
    let total_stacked_width: usize = layouts.iter().map(StackedLayout::width).sum();
    if total_stacked_width > params.w_stack {
        return ProofShapeError::invalid_stacking(
            StackingProofShapeError::TotalStackedWidthOutOfBounds {
                w_stack: params.w_stack,
                actual: total_stacked_width,
            },
        );
    }

    if stacking_proof.stacking_openings.len() != layouts.len() {
        return ProofShapeError::invalid_stacking(StackingProofShapeError::InvalidStackOpenings {
            expected: layouts.len(),
            actual: stacking_proof.stacking_openings.len(),
        });
    }

    for (commit_idx, (openings, layout)) in stacking_proof
        .stacking_openings
        .iter()
        .zip(layouts)
        .enumerate()
    {
        let stacked_matrix_width = layout.width();
        if openings.len() != stacked_matrix_width {
            return ProofShapeError::invalid_stacking(
                StackingProofShapeError::InvalidStackOpeningsPerMatrix {
                    commit_idx,
                    expected: stacked_matrix_width,
                    actual: openings.len(),
                },
            );
        }
    }

    // WHIR PROOF SHAPE

    let log_stacked_height = params.log_stacked_height();
    let num_whir_rounds = params.num_whir_rounds();
    let num_whir_sumcheck_rounds = params.num_whir_sumcheck_rounds();
    let k_whir = params.k_whir();
    debug_assert_ne!(num_whir_rounds, 0);

    if whir_proof.whir_sumcheck_polys.len() != num_whir_sumcheck_rounds {
        return ProofShapeError::invalid_whir(WhirProofShapeError::InvalidSumcheckPolys {
            expected: num_whir_sumcheck_rounds,
            actual: whir_proof.whir_sumcheck_polys.len(),
        });
    } else if whir_proof.codeword_commits.len() != num_whir_rounds - 1 {
        return ProofShapeError::invalid_whir(WhirProofShapeError::InvalidCodewordCommits {
            expected: num_whir_rounds - 1,
            actual: whir_proof.codeword_commits.len(),
        });
    } else if whir_proof.ood_values.len() != num_whir_rounds - 1 {
        return ProofShapeError::invalid_whir(WhirProofShapeError::InvalidOodValues {
            expected: num_whir_rounds - 1,
            actual: whir_proof.ood_values.len(),
        });
    } else if whir_proof.folding_pow_witnesses.len() != num_whir_sumcheck_rounds {
        return ProofShapeError::invalid_whir(WhirProofShapeError::InvalidFoldingPowWitnesses {
            expected: num_whir_sumcheck_rounds,
            actual: whir_proof.folding_pow_witnesses.len(),
        });
    } else if whir_proof.query_phase_pow_witnesses.len() != num_whir_rounds {
        return ProofShapeError::invalid_whir(WhirProofShapeError::InvalidQueryPhasePowWitnesses {
            expected: num_whir_rounds,
            actual: whir_proof.query_phase_pow_witnesses.len(),
        });
    } else if whir_proof.initial_round_opened_rows.len() != layouts.len() {
        return ProofShapeError::invalid_whir(WhirProofShapeError::InvalidInitialRoundOpenedRows {
            expected: layouts.len(),
            actual: whir_proof.initial_round_opened_rows.len(),
        });
    } else if whir_proof.initial_round_merkle_proofs.len() != layouts.len() {
        return ProofShapeError::invalid_whir(
            WhirProofShapeError::InvalidInitialRoundMerkleProofs {
                expected: layouts.len(),
                actual: whir_proof.initial_round_merkle_proofs.len(),
            },
        );
    } else if whir_proof.codeword_opened_values.len() != num_whir_rounds - 1 {
        return ProofShapeError::invalid_whir(WhirProofShapeError::InvalidCodewordOpenedRows {
            expected: num_whir_rounds - 1,
            actual: whir_proof.codeword_opened_values.len(),
        });
    } else if whir_proof.codeword_merkle_proofs.len() != num_whir_rounds - 1 {
        return ProofShapeError::invalid_whir(WhirProofShapeError::InvalidCodewordMerkleProofs {
            expected: num_whir_rounds - 1,
            actual: whir_proof.codeword_merkle_proofs.len(),
        });
    } else if whir_proof.final_poly.len() != 1 << params.log_final_poly_len() {
        return ProofShapeError::invalid_whir(WhirProofShapeError::InvalidFinalPolyLen {
            expected: 1 << params.log_final_poly_len(),
            actual: whir_proof.final_poly.len(),
        });
    }

    let initial_whir_round_num_queries = params.whir.rounds[0].num_queries;
    for (commit_idx, (opened_rows, merkle_proofs)) in whir_proof
        .initial_round_opened_rows
        .iter()
        .zip(&whir_proof.initial_round_merkle_proofs)
        .enumerate()
    {
        if opened_rows.len() != initial_whir_round_num_queries {
            return ProofShapeError::invalid_whir(
                WhirProofShapeError::InvalidInitialRoundOpenedRowsQueries {
                    commit_idx,
                    expected: initial_whir_round_num_queries,
                    actual: opened_rows.len(),
                },
            );
        } else if merkle_proofs.len() != initial_whir_round_num_queries {
            return ProofShapeError::invalid_whir(
                WhirProofShapeError::InvalidInitialRoundMerkleProofsQueries {
                    commit_idx,
                    expected: initial_whir_round_num_queries,
                    actual: merkle_proofs.len(),
                },
            );
        }
        let width = stacking_proof.stacking_openings[commit_idx].len();
        for (opened_idx, rows) in opened_rows.iter().enumerate() {
            if rows.len() != 1 << k_whir {
                return ProofShapeError::invalid_whir(
                    WhirProofShapeError::InvalidInitialRoundOpenedRowK {
                        opened_idx,
                        commit_idx,
                        expected: 1 << k_whir,
                        actual: rows.len(),
                    },
                );
            }
            for (row_idx, row) in rows.iter().enumerate() {
                if row.len() != width {
                    return ProofShapeError::invalid_whir(
                        WhirProofShapeError::InvalidInitialRoundOpenedRowWidth {
                            row_idx,
                            commit_idx,
                            expected: width,
                            actual: row.len(),
                        },
                    );
                }
            }
        }

        let merkle_depth = (log_stacked_height + params.log_blowup).saturating_sub(k_whir);
        for (opened_idx, proof) in merkle_proofs.iter().enumerate() {
            if proof.len() != merkle_depth {
                return ProofShapeError::invalid_whir(
                    WhirProofShapeError::InvalidInitialRoundMerkleProofDepth {
                        opened_idx,
                        commit_idx,
                        expected: merkle_depth,
                        actual: proof.len(),
                    },
                );
            }
        }
    }

    for (round_minus_one, (opened_values_per_query, merkle_proofs)) in whir_proof
        .codeword_opened_values
        .iter()
        .zip(&whir_proof.codeword_merkle_proofs)
        .take(num_whir_rounds - 1)
        .enumerate()
    {
        let round = round_minus_one + 1;
        let num_queries = params.whir.rounds[round].num_queries;
        if opened_values_per_query.len() != num_queries {
            return ProofShapeError::invalid_whir(
                WhirProofShapeError::InvalidCodewordOpenedRowsQueries {
                    round,
                    expected: num_queries,
                    actual: opened_values_per_query.len(),
                },
            );
        } else if merkle_proofs.len() != num_queries {
            return ProofShapeError::invalid_whir(
                WhirProofShapeError::InvalidCodewordMerkleProofsQueries {
                    round,
                    expected: num_queries,
                    actual: merkle_proofs.len(),
                },
            );
        }

        for (opened_idx, opened_values) in opened_values_per_query.iter().enumerate() {
            if opened_values.len() != 1 << params.k_whir() {
                return ProofShapeError::invalid_whir(
                    WhirProofShapeError::InvalidCodewordOpenedValues {
                        round,
                        opened_idx,
                        expected: 1 << params.k_whir(),
                        actual: opened_values.len(),
                    },
                );
            }
        }

        let merkle_depth = log_stacked_height + params.log_blowup - k_whir - round;
        for (opened_idx, proof) in merkle_proofs.iter().enumerate() {
            if proof.len() != merkle_depth {
                return ProofShapeError::invalid_whir(
                    WhirProofShapeError::InvalidCodewordMerkleProofDepth {
                        round,
                        opened_idx,
                        expected: merkle_depth,
                        actual: proof.len(),
                    },
                );
            }
        }
    }

    // Trusted initial commitment classes pin every width. Legacy common-main is hiding,
    // legacy public commitments and standalone public masks are unsalted. Native codeword
    // salt policy is unchanged and independent of the initial commitment classes.
    #[cfg(feature = "hiding-merkle")]
    {
        let bad = |location, expected, actual| {
            ProofShapeError::invalid_whir(WhirProofShapeError::InvalidSalts {
                location,
                expected,
                actual,
            })
        };
        let main_w = SC::MERKLE_SALT_ELEMS;
        let cw_w = crate::hiding::salt_width::<SC::F, SC::EF>(SC::MERKLE_SALT_ELEMS);
        if whir_proof.initial_round_salts.len() != layouts.len() {
            return bad(
                "initial_round_salts commits",
                layouts.len(),
                whir_proof.initial_round_salts.len(),
            );
        }
        for (commit_idx, salts) in whir_proof.initial_round_salts.iter().enumerate() {
            if salts.len() != initial_whir_round_num_queries {
                return bad(
                    "initial_round_salts queries",
                    initial_whir_round_num_queries,
                    salts.len(),
                );
            }
            let w = match initial_policy {
                NativePcsInitialSaltPolicy::LegacyMainAndPublic if commit_idx == 0 => main_w,
                _ => 0,
            };
            if let Some(s) = salts.iter().find(|s| s.len() != w) {
                return bad("initial_round_salts width", w, s.len());
            }
        }
        if whir_proof.codeword_salts.len() != num_whir_rounds - 1 {
            return bad(
                "codeword_salts rounds",
                num_whir_rounds - 1,
                whir_proof.codeword_salts.len(),
            );
        }
        for (round_minus_one, salts) in whir_proof.codeword_salts.iter().enumerate() {
            let num_queries = params.whir.rounds[round_minus_one + 1].num_queries;
            if salts.len() != num_queries {
                return bad("codeword_salts queries", num_queries, salts.len());
            }
            if let Some(s) = salts.iter().find(|s| s.len() != cw_w) {
                return bad("codeword_salts width", cw_w, s.len());
            }
        }
    }

    Ok(())
}
