// NOTE[jpw]: copied from stark-backend but renamed for , now generic in SC

// Keygen API for STARK backend
// Changes:
// - All AIRs can be optional
use std::sync::Arc;

use derivative::Derivative;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    air_builders::symbolic::{
        symbolic_variable::{Entry, SymbolicVariable},
        SymbolicConstraintsDag, SymbolicExpressionNode,
    },
    prover::stacked_pcs::StackedPcsData,
    StarkProtocolConfig, SystemParams,
};

/// Widths of different parts of trace matrix
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TraceWidth {
    pub preprocessed: Option<usize>,
    pub cached_mains: Vec<usize>,
    pub common_main: usize,
}

impl TraceWidth {
    /// Returns the widths of all main traces, including the common main trace if it exists.
    pub fn main_widths(&self) -> Vec<usize> {
        let mut ret = self.cached_mains.clone();
        if self.common_main != 0 {
            ret.push(self.common_main);
        }
        ret
    }

    /// Returns the width of the main trace, i.e., the sum of all cached main widths and the common
    /// main width.
    pub fn main_width(&self) -> usize {
        self.cached_mains.iter().sum::<usize>() + self.common_main
    }

    /// Total width of the trace matrix, including the preprocessed width and main width.
    pub fn total_width(&self) -> usize {
        self.preprocessed.unwrap_or(0) + self.main_width()
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LinearConstraint {
    pub coefficients: Vec<u32>,
    pub threshold: u32,
}

impl LinearConstraint {
    /// Returns true if `self` is logically implied by `other`, i.e.,
    /// whenever `other` is satisfied, `self` is also satisfied.
    pub fn is_implied_by(&self, other: &LinearConstraint) -> bool {
        self.threshold >= other.threshold
            && self
                .coefficients
                .iter()
                .zip(&other.coefficients)
                .all(|(a, b)| a <= b)
    }
}

#[derive(Error, Debug)]
pub enum KeygenError {
    #[error("AIR {name} has zero main trace width")]
    AirWidthZero { name: String },
    #[error("AIR {name} must have at least one constraint or interaction")]
    AirNoConstraintsOrInteractions { name: String },
    #[error("AIR {name} interaction {interaction_index} has a zero-length message")]
    InteractionMessageEmpty {
        name: String,
        interaction_index: usize,
    },
    #[error("Max constraint degree exceeded for AIR {name}: {degree} > {max_degree}")]
    MaxConstraintDegreeExceeded {
        name: String,
        degree: usize,
        max_degree: usize,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[repr(C)]
pub struct StarkVerifyingParams {
    /// Trace sub-matrix widths
    pub width: TraceWidth,
    /// Number of public values for this STARK only
    pub num_public_values: usize,
    /// A flag indicating whether at least one rotated variable is used in any
    /// of the constraints and/or interactions across all trace parts (common,
    /// preprocessed if there is one, all cached).
    pub need_rot: bool,
}

/// Verifier data for preprocessed trace for a single AIR.
///
/// Currently assumes each AIR has it's own preprocessed commitment
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VerifierSinglePreprocessedData<Digest> {
    /// Commitment to the preprocessed trace.
    pub commit: Digest,
    /// The hypercube dimension of the preprocessed data _before stacking_ (log_height -
    /// vk.l_skip).
    pub hypercube_dim: isize,
    /// The width of the data after stacking.
    pub stacking_width: usize,
    /// z0 fork, feature `shared-preprocessed` (M5): index of this AIR's preprocessed trace among
    /// the matrices of the shared preprocessed commitment (`commit` is the shared commitment).
    #[cfg(feature = "shared-preprocessed")]
    pub shared_mat_index: usize,
}

impl<Digest> VerifierSinglePreprocessedData<Digest> {
    /// Index of this AIR's trace among the matrices of its preprocessed commitment: always 0 for
    /// a per-AIR commitment, the position in the shared commitment under `shared-preprocessed`.
    pub fn mat_index(&self) -> usize {
        #[cfg(feature = "shared-preprocessed")]
        return self.shared_mat_index;
        #[cfg(not(feature = "shared-preprocessed"))]
        0
    }
}

/// Verifying key for a single STARK (corresponding to single AIR matrix)
#[derive(Clone, Debug, Serialize, Deserialize)]
#[repr(C)]
pub struct StarkVerifyingKey<F, Digest> {
    /// Preprocessed trace data, if any
    pub preprocessed_data: Option<VerifierSinglePreprocessedData<Digest>>,
    /// Parameters of the STARK
    pub params: StarkVerifyingParams,
    /// Symbolic constraints of the AIR in all challenge phases. This is
    /// a serialization of the constraints in the AIR.
    pub symbolic_constraints: SymbolicConstraintsDag<F>,
    /// The maximum degree of any polynomial (constraint or interaction) for this AIR.
    pub max_constraint_degree: u8,
    /// True means this AIR must have non-empty trace.
    pub is_required: bool,
    /// Symbolic variables referenced unreferenced by the AIR.
    pub unused_variables: Vec<SymbolicVariable<F>>,
}

/// Common verifying key for multiple AIRs.
///
/// This struct contains the necessary data for the verifier to verify proofs generated for
/// multiple AIRs using a single verifying key.
#[derive(Derivative)]
#[cfg_attr(not(feature = "keccak-gkr"), derive(Serialize, Deserialize))]
#[derivative(Clone(bound = ""), Debug(bound = ""))]
#[cfg_attr(not(feature = "keccak-gkr"), serde(bound = ""))]
pub struct MultiStarkVerifyingKey<SC: StarkProtocolConfig> {
    /// All parts of the verifying key needed by the verifier, except
    /// the `pre_hash` used to initialize the Fiat-Shamir transcript.
    pub inner: MultiStarkVerifyingKey0<SC>,
    /// The hash of all other parts of the verifying key. The Fiat-Shamir hasher will
    /// initialize by observing this hash.
    pub pre_hash: SC::Digest,
}

/// Everything in [MultiStarkVerifyingKey] except the `pre_hash` used to initialize the Fiat-Shamir
/// transcript.
#[derive(Derivative, Serialize, Deserialize)]
#[derivative(Clone(bound = ""), Debug(bound = ""))]
#[serde(bound = "")]
pub struct MultiStarkVerifyingKey0<SC: StarkProtocolConfig> {
    pub params: SystemParams,
    pub per_air: Vec<StarkVerifyingKey<SC::F, SC::Digest>>,
    pub trace_height_constraints: Vec<LinearConstraint>,
    /// z0 fork, feature `keccak-gkr`: AIRs whose rows are Keccak-f instances, in instance order.
    /// Not in this struct's encoding: keys without links keep their bytes, and the links follow
    /// the key in [`MultiStarkVerifyingKey`]'s and in the pre-hash's encoding.
    #[cfg(feature = "keccak-gkr")]
    #[serde(skip)]
    pub keccak: Vec<crate::zk::keccak_link::KeccakLink>,
}

/// Proving key for a single STARK (corresponding to single AIR matrix)
#[derive(Derivative, Serialize, Deserialize)]
#[derivative(Clone(bound = ""))]
#[serde(bound = "")]
pub struct StarkProvingKey<SC: StarkProtocolConfig> {
    /// Type name of the AIR, for display purposes only
    pub air_name: String,
    /// Verifying key
    pub vk: StarkVerifyingKey<SC::F, SC::Digest>,
    /// Prover only data for preprocessed trace
    pub preprocessed_data: Option<Arc<StackedPcsData<SC::F, SC::Digest>>>,
}

/// Common proving key for multiple AIRs.
///
/// This struct contains the necessary data for the prover to generate proofs for multiple AIRs
/// using a single proving key.
#[derive(Derivative)]
#[cfg_attr(not(feature = "keccak-gkr"), derive(Serialize, Deserialize))]
#[derivative(Clone(bound = ""))]
#[cfg_attr(not(feature = "keccak-gkr"), serde(bound = ""))]
pub struct MultiStarkProvingKey<SC: StarkProtocolConfig> {
    pub per_air: Vec<StarkProvingKey<SC>>,
    pub trace_height_constraints: Vec<LinearConstraint>,
    /// Maximum degree of constraints across all AIRs
    pub max_constraint_degree: usize,
    pub params: SystemParams,
    /// See [MultiStarkVerifyingKey]
    pub vk_pre_hash: SC::Digest,
    #[cfg(feature = "keccak-gkr")]
    pub keccak: Vec<crate::zk::keccak_link::KeccakLink>,
}

impl<Val, Com> StarkVerifyingKey<Val, Com> {
    pub fn num_cached_mains(&self) -> usize {
        self.params.width.cached_mains.len()
    }

    pub fn num_parts(&self) -> usize {
        1 + self.num_cached_mains() + (self.preprocessed_data.is_some() as usize)
    }

    pub fn has_interaction(&self) -> bool {
        !self.symbolic_constraints.interactions.is_empty()
    }

    pub fn num_interactions(&self) -> usize {
        self.symbolic_constraints.interactions.len()
    }

    /// Converts from a main part index (as used by the constraint DAG) to the
    /// commitment part indexing scheme that includes preprocessed trace.
    pub fn dag_main_part_index_to_commit_index(&self, index: usize) -> usize {
        // In the dag, common main is the final part index.
        if index == self.num_cached_mains() {
            0
        } else {
            index + 1 + self.preprocessed_data.is_some() as usize
        }
    }

    /// Per opening part (common main, preprocessed if any, cached mains), per column: whether the
    /// column has a rotated opening, that is whether a constraint or an interaction reads it on
    /// the next row. Taken from the constraint DAG; all false without `need_rot`.
    pub fn rot_columns(&self) -> Vec<Vec<bool>> {
        let w = &self.params.width;
        let mut main: Vec<Vec<bool>> = w.cached_mains.iter().chain([&w.common_main]).map(|&n| vec![false; n]).collect();
        let mut prep = vec![false; w.preprocessed.unwrap_or(0)];
        if self.params.need_rot {
            for node in &self.symbolic_constraints.constraints.nodes {
                let SymbolicExpressionNode::Variable(v) = node else { continue };
                let col = match v.entry {
                    Entry::Preprocessed { offset: 1 } => prep.get_mut(v.index),
                    Entry::Main { part_index, offset: 1 } => main.get_mut(part_index).and_then(|p| p.get_mut(v.index)),
                    _ => None,
                };
                if let Some(c) = col {
                    *c = true;
                }
            }
        }
        let mut parts = vec![main.pop().unwrap()];
        if self.preprocessed_data.is_some() {
            parts.push(prep);
        }
        parts.extend(main);
        parts
    }
}

/// Per commitment of the stacked reduction (common main, the preprocessed commitments, the cached
/// mains in trace order), per matrix, per column: whether the column has a rotated opening.
/// `per_trace` are the verifying keys of the present traces in trace order.
pub fn rot_columns_per_commit<Val, Com>(per_trace: &[&StarkVerifyingKey<Val, Com>]) -> Vec<Vec<Vec<bool>>> {
    let rot: Vec<Vec<Vec<bool>>> = per_trace.iter().map(|vk| vk.rot_columns()).collect();
    let mut out = vec![rot.iter().map(|r| r[0].clone()).collect::<Vec<_>>()];
    let has_prep = |t: usize| per_trace[t].preprocessed_data.is_some();
    #[cfg(feature = "shared-preprocessed")]
    {
        let prep: Vec<Vec<bool>> = (0..rot.len()).filter(|&t| has_prep(t)).map(|t| rot[t][1].clone()).collect();
        if !prep.is_empty() {
            out.push(prep);
        }
    }
    for (t, r) in rot.iter().enumerate() {
        let first = 1 + usize::from(has_prep(t));
        #[cfg(not(feature = "shared-preprocessed"))]
        if has_prep(t) {
            out.push(vec![r[1].clone()]);
        }
        for cached in &r[first..] {
            out.push(vec![cached.clone()]);
        }
    }
    out
}

impl<SC: StarkProtocolConfig> MultiStarkProvingKey<SC> {
    pub fn get_vk(&self) -> MultiStarkVerifyingKey<SC> {
        MultiStarkVerifyingKey {
            inner: self.get_vk0(),
            pre_hash: self.vk_pre_hash,
        }
    }

    fn get_vk0(&self) -> MultiStarkVerifyingKey0<SC> {
        MultiStarkVerifyingKey0 {
            params: self.params.clone(),
            per_air: self.per_air.iter().map(|pk| pk.vk.clone()).collect(),
            trace_height_constraints: self.trace_height_constraints.clone(),
            #[cfg(feature = "keccak-gkr")]
            keccak: self.keccak.clone(),
        }
    }
}

impl<SC: StarkProtocolConfig> MultiStarkVerifyingKey<SC> {
    /// Global maximum constraint degree across all AIRs and Interactions.
    pub fn max_constraint_degree(&self) -> usize {
        self.inner.max_constraint_degree()
    }
}

impl<SC: StarkProtocolConfig> MultiStarkVerifyingKey0<SC> {
    pub fn max_constraint_degree(&self) -> usize {
        self.params.max_constraint_degree
    }
}

// z0 fork, feature `keccak-gkr`: the keys encode as before, followed by the Keccak links when
// there are any. A key is always the whole of its buffer, so a missing last element is an empty
// list and keys without links keep their bytes.
#[cfg(feature = "keccak-gkr")]
mod keccak_serde {
    use std::marker::PhantomData;

    use serde::{
        de::{SeqAccess, Visitor},
        ser::SerializeTuple,
        Deserialize, Deserializer, Serialize, Serializer,
    };

    use super::*;
    use crate::zk::keccak_link::KeccakLink;

    fn links<'de, A: SeqAccess<'de>>(seq: &mut A) -> Vec<KeccakLink> {
        seq.next_element().ok().flatten().unwrap_or_default()
    }

    fn missing<E: serde::de::Error>() -> E {
        E::custom("key too short")
    }

    impl<SC: StarkProtocolConfig> Serialize for MultiStarkVerifyingKey<SC> {
        fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
            let k = &self.inner.keccak;
            let mut t = ser.serialize_tuple(2 + usize::from(!k.is_empty()))?;
            t.serialize_element(&self.inner)?;
            t.serialize_element(&self.pre_hash)?;
            if !k.is_empty() {
                t.serialize_element(k)?;
            }
            t.end()
        }
    }

    impl<'de, SC: StarkProtocolConfig> Deserialize<'de> for MultiStarkVerifyingKey<SC> {
        fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
            struct V<SC>(PhantomData<SC>);
            impl<'de, SC: StarkProtocolConfig> Visitor<'de> for V<SC> {
                type Value = MultiStarkVerifyingKey<SC>;
                fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                    f.write_str("a verifying key")
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    let mut inner: MultiStarkVerifyingKey0<SC> = seq.next_element()?.ok_or_else(missing)?;
                    let pre_hash = seq.next_element()?.ok_or_else(missing)?;
                    inner.keccak = links(&mut seq);
                    Ok(MultiStarkVerifyingKey { inner, pre_hash })
                }
            }
            de.deserialize_tuple(3, V(PhantomData))
        }
    }

    impl<SC: StarkProtocolConfig> Serialize for MultiStarkProvingKey<SC> {
        fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
            let k = &self.keccak;
            let mut t = ser.serialize_tuple(5 + usize::from(!k.is_empty()))?;
            t.serialize_element(&self.per_air)?;
            t.serialize_element(&self.trace_height_constraints)?;
            t.serialize_element(&self.max_constraint_degree)?;
            t.serialize_element(&self.params)?;
            t.serialize_element(&self.vk_pre_hash)?;
            if !k.is_empty() {
                t.serialize_element(k)?;
            }
            t.end()
        }
    }

    impl<'de, SC: StarkProtocolConfig> Deserialize<'de> for MultiStarkProvingKey<SC> {
        fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
            struct V<SC>(PhantomData<SC>);
            impl<'de, SC: StarkProtocolConfig> Visitor<'de> for V<SC> {
                type Value = MultiStarkProvingKey<SC>;
                fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                    f.write_str("a proving key")
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    Ok(MultiStarkProvingKey {
                        per_air: seq.next_element()?.ok_or_else(missing)?,
                        trace_height_constraints: seq.next_element()?.ok_or_else(missing)?,
                        max_constraint_degree: seq.next_element()?.ok_or_else(missing)?,
                        params: seq.next_element()?.ok_or_else(missing)?,
                        vk_pre_hash: seq.next_element()?.ok_or_else(missing)?,
                        keccak: links(&mut seq),
                    })
                }
            }
            de.deserialize_tuple(6, V(PhantomData))
        }
    }
}
