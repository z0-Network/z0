use std::{cmp::max, collections::HashMap, sync::Arc};

use itertools::Itertools;
use p3_air::BaseAir;
use p3_field::{Field, PrimeCharacteristicRing};
use p3_util::log2_strict_usize;
use tracing::instrument;

#[cfg(feature = "shared-preprocessed")]
use crate::prover::stacked_pcs::{rs_code_matrix, stacked_matrix, MerkleTree};
#[cfg(not(feature = "shared-preprocessed"))]
use crate::prover::stacked_pcs::stacked_commit_with;

use crate::{
    air_builders::symbolic::{
        get_symbolic_builder,
        symbolic_variable::{Entry, SymbolicVariable},
        SymbolicConstraintsDag, SymbolicExpressionNode,
    },
    hasher::MerkleHasher,
    keygen::types::{
        KeygenError, LinearConstraint, MultiStarkProvingKey, MultiStarkVerifyingKey0,
        StarkProvingKey, StarkVerifyingKey, StarkVerifyingParams, TraceWidth,
        VerifierSinglePreprocessedData,
    },
    proof::CODEC_VERSION,
    prover::{stacked_pcs::StackedPcsData, ColMajorMatrix, MatrixDimensions},
    AirRef, AnyAir, StarkProtocolConfig, SystemParams,
};

pub mod types;

struct AirKeygenBuilder<SC: StarkProtocolConfig> {
    pub is_required: bool,
    air: AirRef<SC>,
    prep_keygen_data: PrepKeygenData<SC>,
}

/// Stateful builder to create multi-stark proving and verifying keys
/// for system of multiple RAPs with multiple multi-matrix commitments
pub struct MultiStarkKeygenBuilder<SC: StarkProtocolConfig> {
    pub config: SC,
    /// Information for partitioned AIRs.
    partitioned_airs: Vec<AirKeygenBuilder<SC>>,
    #[cfg(feature = "keccak-gkr")]
    keccak: Vec<crate::zk::keccak_link::KeccakLink>,
}

impl<SC: StarkProtocolConfig> MultiStarkKeygenBuilder<SC> {
    pub fn new(config: SC) -> Self {
        Self {
            config,
            partitioned_airs: vec![],
            #[cfg(feature = "keccak-gkr")]
            keccak: vec![],
        }
    }

    /// z0 fork, feature `keccak-gkr`: the AIRs whose rows are Keccak-f instances proven by the
    /// Keccak GKR, in instance order (AIR ids as returned by `add_air`).
    #[cfg(feature = "keccak-gkr")]
    pub fn set_keccak_links(&mut self, links: Vec<crate::zk::keccak_link::KeccakLink>) {
        self.keccak = links;
    }

    pub fn params(&self) -> &SystemParams {
        self.config.params()
    }

    /// Default way to add a single Interactive AIR.
    /// Returns `air_id`
    pub fn add_air(&mut self, air: AirRef<SC>) -> usize {
        self.add_air_impl(air, false)
    }

    pub fn add_required_air(&mut self, air: AirRef<SC>) -> usize {
        self.add_air_impl(air, true)
    }

    #[instrument(level = "debug", skip_all, fields(name = air.name(), is_required = is_required))]
    fn add_air_impl(&mut self, air: AirRef<SC>, is_required: bool) -> usize {
        self.partitioned_airs
            .push(AirKeygenBuilder::new(&self.config, air, is_required));
        self.partitioned_airs.len() - 1
    }

    /// Consume the builder and generate proving key.
    /// The verifying key can be obtained from the proving key.
    pub fn generate_pk(self) -> Result<MultiStarkProvingKey<SC>, KeygenError> {
        let params = self.params().clone();
        let max_constraint_degree = params.max_constraint_degree;
        let pk_per_air: Vec<_> = self
            .partitioned_airs
            .into_iter()
            .map(|keygen_builder| {
                // Second pass: get final constraints, where RAP phase constraints may have changed
                keygen_builder.generate_pk(max_constraint_degree)
            })
            .collect::<Result<Vec<_>, KeygenError>>()?;
        #[cfg(feature = "shared-preprocessed")]
        let pk_per_air = share_preprocessed(&self.config, &params, pk_per_air);

        let mut air_max_constraint_degree = 0;
        #[allow(unused)]
        for (air_id, pk) in pk_per_air.iter().enumerate() {
            let width = &pk.vk.params.width;
            tracing::info!("{:<20} | Constraint Deg = {:<2} | Prep Cols = {:<2} | Main Cols = {:<8} | {:4} Constraints | {:3} Interactions",
                pk.air_name,
                pk.vk.max_constraint_degree,
                width.preprocessed.unwrap_or(0),
                format!("{:?}",width.main_widths()),
                pk.vk.symbolic_constraints.constraints.constraint_idx.len(),
                pk.vk.symbolic_constraints.interactions.len(),
            );
            air_max_constraint_degree = max(air_max_constraint_degree, pk.vk.max_constraint_degree);
            tracing::debug!(
                "On Buses {:?}",
                pk.vk
                    .symbolic_constraints
                    .interactions
                    .iter()
                    .map(|i| i.bus_index)
                    .collect_vec()
            );
            #[cfg(feature = "metrics")]
            {
                let labels = [
                    ("air_name", pk.air_name.clone()),
                    ("air_id", air_id.to_string()),
                ];
                metrics::counter!("constraint_deg", &labels)
                    .absolute(pk.vk.max_constraint_degree as u64);
                // column info will be logged by prover later
                metrics::counter!("constraints", &labels)
                    .absolute(pk.vk.symbolic_constraints.constraints.constraint_idx.len() as u64);
                metrics::counter!("interactions", &labels)
                    .absolute(pk.vk.symbolic_constraints.interactions.len() as u64);
                metrics::counter!("need_rot", &labels).absolute(pk.vk.params.need_rot as u64);
            }
        }
        if max_constraint_degree != air_max_constraint_degree as usize {
            tracing::info!(
            "Actual max constraint degree across all AIRs ({air_max_constraint_degree}) does not match configured max constraint degree ({max_constraint_degree})",
        );
        }

        let num_airs = pk_per_air.len();
        let base_order = SC::F::order().to_u32_digits()[0];
        let mut count_weight_per_air_per_bus_index = HashMap::new();

        let mut num_interactions_per_air: Vec<u32> = Vec::with_capacity(num_airs);
        // We compute the a_i's for the constraints of the form a_0 n_0 + ... + a_{k-1} n_{k-1} <
        // a_k, First the constraints that the total number of interactions on each bus is
        // at most the base field order.
        for (air_idx, pk) in pk_per_air.iter().enumerate() {
            let constraints = &pk.vk.symbolic_constraints;
            num_interactions_per_air.push(constraints.interactions.len().try_into().unwrap());
            for interaction in &constraints.interactions {
                // Also make sure that this of interaction is valid given the security params.
                // +1 because of the bus
                let max_msg_len = params.logup.max_message_length();
                // plus one because of the bus
                let total_message_length = interaction.message.len() + 1;
                assert!(
                    total_message_length <= max_msg_len,
                    "interaction message with bus has length {}, which is more than max {max_msg_len}",
                    total_message_length,
                );

                let b = interaction.bus_index;
                let constraint = count_weight_per_air_per_bus_index
                    .entry(b)
                    .or_insert_with(|| LinearConstraint {
                        coefficients: vec![0; num_airs],
                        threshold: base_order,
                    });
                constraint.coefficients[air_idx] += interaction.count_weight;
            }
        }

        let log_up_security_params = params.logup;

        // Collect all constraints: per-bus sorted by bus index, then global.
        let mut all_constraints: Vec<LinearConstraint> = count_weight_per_air_per_bus_index
            .into_iter()
            .sorted_by_key(|(bus_index, _)| *bus_index)
            .map(|(_, constraint)| constraint)
            .collect_vec();

        all_constraints.push(LinearConstraint {
            coefficients: num_interactions_per_air,
            threshold: log_up_security_params.max_interaction_count,
        });

        // Minimize: keep only constraints not implied by any other.
        let mut trace_height_constraints: Vec<LinearConstraint> = Vec::new();
        for constraint in all_constraints {
            if trace_height_constraints
                .iter()
                .any(|c| constraint.is_implied_by(c))
            {
                continue;
            }
            trace_height_constraints.retain(|c| !c.is_implied_by(&constraint));
            trace_height_constraints.push(constraint);
        }

        let pre_vk: MultiStarkVerifyingKey0<SC> = MultiStarkVerifyingKey0 {
            params: params.clone(),
            per_air: pk_per_air.iter().map(|pk| pk.vk.clone()).collect(),
            trace_height_constraints: trace_height_constraints.clone(),
            #[cfg(feature = "keccak-gkr")]
            keccak: self.keccak.clone(),
        };
        // To protect against weak Fiat-Shamir, we hash the "pre"-verifying key and include it in
        // the final verifying key. This just needs to commit to the verifying key and does
        // not need to be verified by the verifier, so we just use postcard to serialize it.
        let vk_bytes = vk0_bytes(&pre_vk);
        tracing::debug!("pre-vkey: {} bytes", vk_bytes.len());
        // Since postcard serialization is not self-describing, we include a version for domain
        // separation. For further domain separation, we include the byte length.
        let versioned_vk_bytes = CODEC_VERSION
            .to_le_bytes()
            .into_iter()
            .chain((vk_bytes.len() as u64).to_le_bytes())
            .chain(vk_bytes);
        // Purely to get type compatibility and convenience, we hash using the native hash
        let vk_pre_hash = self.config.hasher().hash_slice(
            &versioned_vk_bytes
                .into_iter()
                .map(SC::F::from_u8)
                .collect_vec(),
        );

        Ok(MultiStarkProvingKey {
            params,
            per_air: pk_per_air,
            trace_height_constraints,
            max_constraint_degree,
            vk_pre_hash,
            #[cfg(feature = "keccak-gkr")]
            keccak: self.keccak,
        })
    }
}

impl<SC: StarkProtocolConfig> AirKeygenBuilder<SC> {
    pub fn new(config: &SC, air: AirRef<SC>, is_required: bool) -> Self {
        let prep_keygen_data = PrepKeygenData::new(config.hasher(), config.params(), air.as_ref());
        Self {
            is_required,
            air,
            prep_keygen_data,
        }
    }

    /// `max_constraint_degree` is the global max constraint degree. If this AIR's constraint degree
    /// exceeds it, an error will be returned.
    pub fn generate_pk(
        self,
        max_constraint_degree: usize,
    ) -> Result<StarkProvingKey<SC>, KeygenError> {
        let air_name = self.air.name();

        let width = self.trace_width();
        if width.main_width() == 0 {
            return Err(KeygenError::AirWidthZero { name: air_name });
        }

        let symbolic_builder = get_symbolic_builder(self.air.as_ref(), &width);
        let num_public_values = symbolic_builder.num_public_values();

        let symbolic_constraints = symbolic_builder.constraints();
        if symbolic_constraints.constraints.is_empty()
            && symbolic_constraints.interactions.is_empty()
        {
            return Err(KeygenError::AirNoConstraintsOrInteractions { name: air_name });
        }
        if let Some(interaction_index) = symbolic_constraints
            .interactions
            .iter()
            .position(|interaction| interaction.message.is_empty())
        {
            return Err(KeygenError::InteractionMessageEmpty {
                name: air_name,
                interaction_index,
            });
        }
        let constraint_degree = symbolic_constraints.max_constraint_degree();
        if constraint_degree > max_constraint_degree {
            return Err(KeygenError::MaxConstraintDegreeExceeded {
                name: air_name.clone(),
                degree: constraint_degree,
                max_degree: max_constraint_degree,
            });
        }

        let Self {
            prep_keygen_data:
                PrepKeygenData {
                    verifier_data: preprocessed_vdata,
                    prover_data: prep_prover_data,
                },
            ..
        } = self;

        let dag = SymbolicConstraintsDag::from(symbolic_constraints);
        let max_rotation = dag.constraints.max_rotation();
        debug_assert!(max_rotation <= 1);
        let need_rot = max_rotation == 1;
        let vparams = StarkVerifyingParams {
            width,
            num_public_values,
            need_rot,
        };

        let unused_variables = find_unused_vars(&dag, &vparams.width, need_rot);
        let vk = StarkVerifyingKey {
            preprocessed_data: preprocessed_vdata,
            params: vparams,
            symbolic_constraints: dag,
            max_constraint_degree: constraint_degree
                .try_into()
                .expect("constraint degree should fit in u8"),
            is_required: self.is_required,
            unused_variables,
        };
        Ok(StarkProvingKey {
            air_name,
            vk,
            preprocessed_data: prep_prover_data,
        })
    }

    fn trace_width(&self) -> TraceWidth {
        TraceWidth {
            preprocessed: self.prep_keygen_data.width(),
            cached_mains: self.air.cached_main_widths(),
            common_main: self.air.common_main_width(),
        }
    }
}

/// z0 fork, feature `shared-preprocessed` (M5): the AIRs with a preprocessed trace, in the order of
/// their matrices in the shared preprocessed commitment: descending height, then AIR index (the
/// order of present traces in a proof).
#[cfg(feature = "shared-preprocessed")]
pub fn shared_preprocessed_order<F, D>(per_air: &[StarkVerifyingKey<F, D>]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..per_air.len())
        .filter(|&i| per_air[i].preprocessed_data.is_some())
        .collect();
    order.sort_by_key(|&i| {
        let dim = per_air[i].preprocessed_data.as_ref().unwrap().hypercube_dim;
        (std::cmp::Reverse(dim), i)
    });
    order
}

/// z0 fork, feature `shared-preprocessed` (M5): replaces the per-AIR preprocessed commitments by
/// one stacked commitment of all preprocessed traces (one WHIR commitment instead of one per
/// AIR). Every AIR keeps its own `hypercube_dim`; `commit`, `stacking_width` and the prover data
/// become the shared ones, and `shared_mat_index` locates the AIR's matrix.
#[cfg(feature = "shared-preprocessed")]
fn share_preprocessed<SC: StarkProtocolConfig>(
    config: &SC,
    params: &SystemParams,
    mut pk_per_air: Vec<StarkProvingKey<SC>>,
) -> Vec<StarkProvingKey<SC>> {
    let vks: Vec<_> = pk_per_air.iter().map(|pk| pk.vk.clone()).collect();
    let order = shared_preprocessed_order(&vks);
    if order.is_empty() {
        return pk_per_air;
    }
    // Each AIR's own copy is released as soon as it is read, and the traces before encoding.
    let traces: Vec<ColMajorMatrix<SC::F>> = order
        .iter()
        .map(|&i| pk_per_air[i].preprocessed_data.take().unwrap().mat_view(0).to_matrix())
        .collect();
    let refs: Vec<&ColMajorMatrix<SC::F>> = traces.iter().collect();
    let (q_trace, layout) =
        stacked_matrix(params.l_skip, params.n_stack, &refs).expect("shared preprocessed matrix");
    drop(refs);
    drop(traces);
    let rs_matrix = rs_code_matrix(params.l_skip, params.log_blowup, &q_trace)
        .expect("shared preprocessed codeword");
    let tree = MerkleTree::new(config.hasher(), rs_matrix, 1 << params.k_whir(), params.whir.leaf)
        .expect("shared preprocessed commitment");
    let commit = tree.root().expect("shared preprocessed commitment");
    let data = Arc::new(StackedPcsData::new(layout, q_trace, tree));
    for (mat_idx, &i) in order.iter().enumerate() {
        let pk = &mut pk_per_air[i];
        let v = pk.vk.preprocessed_data.as_mut().unwrap();
        v.commit = commit;
        v.stacking_width = data.matrix.width();
        v.shared_mat_index = mat_idx;
        pk.preprocessed_data = Some(data.clone());
    }
    pk_per_air
}

pub(super) struct PrepKeygenData<SC: StarkProtocolConfig> {
    pub verifier_data: Option<VerifierSinglePreprocessedData<SC::Digest>>,
    pub prover_data: Option<Arc<StackedPcsData<SC::F, SC::Digest>>>,
}

impl<SC: StarkProtocolConfig> PrepKeygenData<SC> {
    fn new(hasher: &SC::Hasher, params: &SystemParams, air: &dyn AnyAir<SC>) -> Self {
        let preprocessed_trace = BaseAir::<SC::F>::preprocessed_trace(air);
        let vpdata_opt = preprocessed_trace.map(|trace| {
            let trace = ColMajorMatrix::from_row_major(&trace);
            // the shared commitment replaces this one: keep the stacked trace only
            #[cfg(feature = "shared-preprocessed")]
            let (commit, data) = {
                let _ = hasher;
                let (q_trace, layout) =
                    stacked_matrix(params.l_skip, params.n_stack, &[&trace]).unwrap();
                let tree = MerkleTree::placeholder(1 << params.k_whir());
                (SC::Digest::default(), StackedPcsData::new(layout, q_trace, tree))
            };
            #[cfg(not(feature = "shared-preprocessed"))]
            let (commit, data) = stacked_commit_with(
                hasher,
                params.l_skip,
                params.n_stack,
                params.log_blowup,
                params.k_whir(),
                params.whir.leaf,
                &[&trace],
            )
            .unwrap();
            debug_assert_eq!(trace.width(), data.mat_view(0).width());
            let vdata = VerifierSinglePreprocessedData {
                commit,
                hypercube_dim: log2_strict_usize(trace.height()) as isize - params.l_skip as isize,
                stacking_width: data.matrix.width(),
                #[cfg(feature = "shared-preprocessed")]
                shared_mat_index: 0,
            };
            let pdata = Arc::new(data);
            (vdata, pdata)
        });
        if let Some((vdata, pdata)) = vpdata_opt {
            Self {
                prover_data: Some(pdata),
                verifier_data: Some(vdata),
            }
        } else {
            Self {
                prover_data: None,
                verifier_data: None,
            }
        }
    }

    fn width(&self) -> Option<usize> {
        self.prover_data.as_ref().map(|d| d.mat_view(0).width())
    }
}

pub(crate) fn find_unused_vars<F: Field>(
    constraints: &SymbolicConstraintsDag<F>,
    width: &TraceWidth,
    need_rot: bool,
) -> Vec<SymbolicVariable<F>> {
    let preprocessed_width = width.preprocessed.unwrap_or(0);
    let mut preprocessed_present = vec![vec![false; 2]; preprocessed_width];

    let mut main_present = vec![];
    for width in width.main_widths() {
        main_present.push(vec![vec![false; 2]; width]);
    }

    for node in &constraints.constraints.nodes {
        let SymbolicExpressionNode::Variable(var) = node else {
            continue;
        };

        match var.entry {
            Entry::Preprocessed { offset } => {
                preprocessed_present[var.index][offset] = true;
            }
            Entry::Main { part_index, offset } => {
                main_present[part_index][var.index][offset] = true;
            }
            Entry::Public => {}
            Entry::Challenge => unreachable!(),
        }
    }

    let mut missing = vec![];
    for (index, presents) in preprocessed_present.iter().enumerate() {
        for (offset, present) in presents.iter().enumerate() {
            if !present && (offset == 0 || need_rot) {
                missing.push(SymbolicVariable::new(Entry::Preprocessed { offset }, index));
            }
        }
    }
    for (part_index, present_per_part) in main_present.iter().enumerate() {
        for (index, presents) in present_per_part.iter().enumerate() {
            for (offset, present) in presents.iter().enumerate() {
                if !present && (offset == 0 || need_rot) {
                    missing.push(SymbolicVariable::new(
                        Entry::Main { part_index, offset },
                        index,
                    ));
                }
            }
        }
    }
    missing
}

/// z0 fork, feature `pq128` (audit finding ZK-2): recompute the verifying-key pre-hash from the
/// key body exactly as [`MultiStarkKeygenBuilder::generate_pk`] does, so a verifier can refuse a
/// key whose `pre_hash` disagrees with the parameters and AIRs it actually evaluates.
#[cfg(feature = "pq128")]
pub fn compute_vk_pre_hash<SC: StarkProtocolConfig>(
    config: &SC,
    vk0: &crate::keygen::types::MultiStarkVerifyingKey0<SC>,
) -> SC::Digest {
    use crate::hasher::MerkleHasher;
    let vk_bytes = vk0_bytes(vk0);
    let versioned_vk_bytes = CODEC_VERSION
        .to_le_bytes()
        .into_iter()
        .chain((vk_bytes.len() as u64).to_le_bytes())
        .chain(vk_bytes);
    config.hasher().hash_slice(
        &versioned_vk_bytes
            .into_iter()
            .map(SC::F::from_u8)
            .collect_vec(),
    )
}

/// The pre-hashed encoding of a key body: its postcard bytes, then the Keccak links when there
/// are any (z0 fork, feature `keccak-gkr`), so keys without links hash as before.
fn vk0_bytes<SC: StarkProtocolConfig>(vk0: &crate::keygen::types::MultiStarkVerifyingKey0<SC>) -> Vec<u8> {
    #[allow(unused_mut)]
    let mut b = postcard::to_allocvec(vk0).expect("vk serializes");
    #[cfg(feature = "keccak-gkr")]
    if !vk0.keccak.is_empty() {
        b.extend(postcard::to_allocvec(&vk0.keccak).expect("links serialize"));
    }
    b
}
