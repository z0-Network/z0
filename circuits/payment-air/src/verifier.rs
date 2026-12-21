//! Verifier entry point.
//!
//! `engine.verify` accepts whichever public values a proof carries. A [`ShapeVerifier`] is fixed
//! at setup to one shape (its verifying key and AIR layout) and verifies a proof only against
//! public values it **rebuilds itself** from the expected statement: the bytes of every public
//! object of the shape (for a payment: canonical statement fields and the ledger-supplied
//! context) and, for the origin tree, the count. Any difference - length, AIR, or value - is
//! refused before the proof is verified, so a valid proof for statement A never verifies as a
//! proof for statement B.

use std::collections::HashMap;

use openvm_stark_backend::{keygen::types::MultiStarkVerifyingKey, proof::Proof, AirRef, StarkEngine};

use crate::{
    merkle::INDEX_BITS,
    program::{build, evaluate, ObjId, ObjKind, Program, Witness},
    Engine, F, SC,
};
use openvm_stark_backend::p3_field::PrimeCharacteristicRing;

/// Expected public statement of one shape instance.
#[derive(Clone, Debug, Default)]
pub struct ExpectedStatement {
    /// bytes of every `Public` object of the program
    pub public: HashMap<ObjId, Vec<u8>>,
    /// origin-tree leaf count (if the shape has the index comparator)
    pub count: Option<u64>,
}

#[derive(Debug)]
pub enum VerifyError {
    /// the expected statement does not fit the shape (missing object, wrong length)
    Statement(String),
    /// the proof's public values differ from the ones rebuilt from the expected statement
    PublicValuesMismatch { air: usize },
    /// the proof leaves out an AIR of the pinned key (every AIR is required)
    AirAbsent { air: usize },
    /// the key makes an AIR optional
    OptionalAir { air: usize },
    /// the proof itself does not verify
    Proof(String),
}

/// AIRs of a shape and their names, independent of any witness (built from a zero witness; the
/// AIR list, order and preprocessed wiring depend only on the program).
pub fn shape_airs(p: &Program) -> (Vec<AirRef<SC>>, Vec<String>) {
    let b = build(p, &evaluate(p, &zero_witness(p)));
    (b.airs, b.names)
}

/// The AIR names of `p`, as [`shape_airs`] gives them, without building the traces.
pub fn shape_names(p: &Program) -> Vec<String> {
    crate::program::air_names(p, &evaluate(p, &zero_witness(p)))
}

/// A witness of zero bytes, bits and count for `p`.
pub fn zero_witness(p: &Program) -> Witness {
    let mut w = Witness::default();
    for (o, (kind, len)) in p.objs.iter().enumerate().skip(1) {
        if matches!(kind, ObjKind::Blob | ObjKind::Public | ObjKind::External) {
            w.bytes.insert(o as ObjId, vec![0; *len]);
        }
    }
    w.bits = vec![false; p.merkle.len()];
    w.count = p.index_cmp.then_some(0);
    w
}

/// Public values per AIR (key order) rebuilt from the expected statement. `extra_airs` AIRs
/// without public values follow the program's AIRs.
pub fn expected_public_values(
    p: &Program,
    names: &[String],
    extra_airs: usize,
    st: &ExpectedStatement,
) -> Result<Vec<Vec<F>>, VerifyError> {
    let mut out = Vec::with_capacity(names.len() + extra_airs);
    for name in names {
        out.push(match name.as_str() {
            "public" => {
                let mut v = vec![];
                for (o, (kind, len)) in p.objs.iter().enumerate().skip(1) {
                    if matches!(kind, ObjKind::Public) {
                        let bytes = st
                            .public
                            .get(&(o as ObjId))
                            .ok_or_else(|| VerifyError::Statement(format!("missing public object {o}")))?;
                        if bytes.len() != *len {
                            return Err(VerifyError::Statement(format!("public object {o}: length {} != {len}", bytes.len())));
                        }
                        v.extend(bytes.iter().map(|&b| F::from_u8(b)));
                    }
                }
                v
            }
            "index" => {
                let c = st.count.ok_or_else(|| VerifyError::Statement("missing origin count".into()))?;
                if c > 1u64 << INDEX_BITS {
                    return Err(VerifyError::Statement("origin count above capacity".into()));
                }
                (0..=INDEX_BITS).map(|l| F::from_bool((c >> l) & 1 == 1)).collect()
            }
            _ => vec![],
        });
    }
    out.extend(std::iter::repeat_n(vec![], extra_airs));
    Ok(out)
}

/// A verifier fixed to one shape: verifying key and AIR layout pinned at setup.
pub struct ShapeVerifier {
    pub engine: Engine,
    pub vk: MultiStarkVerifyingKey<SC>,
    pub program: Program,
    pub names: Vec<String>,
    pub extra_airs: usize,
    /// the key's preprocessed commitment, rebuilt: proofs on the wire then leave out its openings
    pub prep: Option<crate::wire::Prep>,
    /// byte form of the proofs on the wire
    pub encoding: crate::wire::Encoding,
}

impl ShapeVerifier {
    /// `extra` = AIRs appended after the program's (e.g. NTT, ML-DSA, range table), in order.
    pub fn new(engine: Engine, program: Program, extra: Vec<AirRef<SC>>) -> Self {
        let (mut airs, names) = shape_airs(&program);
        let extra_airs = extra.len();
        airs.extend(extra);
        let (_pk, vk) = crate::keygen(&engine, &airs);
        Self { engine, vk, program, names, extra_airs, prep: None, encoding: Default::default() }
    }

    /// Rebuilds the preprocessed commitment of the key from `airs`, all AIRs of the key in order;
    /// refused unless it is the key's.
    pub fn with_prep(mut self, airs: &[AirRef<SC>]) -> Result<Self, String> {
        self.prep = crate::wire::prep_tree(&self.engine, &self.vk, airs)?;
        Ok(self)
    }

    /// Proofs on the wire in the byte form `encoding`.
    pub fn with_encoding(mut self, encoding: crate::wire::Encoding) -> Self {
        self.encoding = encoding;
        self
    }

    /// [`Self::with_prep`] through the cache file `cache` when there is one (pqzk build, see
    /// `prep_cache`): `airs` is called only to rebuild it.
    pub fn with_prep_cached(
        mut self,
        airs: impl FnOnce() -> Result<Vec<AirRef<SC>>, String>,
        cache: Option<&std::path::Path>,
    ) -> Result<Self, String> {
        self.prep = match cache {
            Some(path) => crate::wire::prep_tree_cached(&self.engine, &self.vk, airs, path)?,
            None => crate::wire::prep_tree(&self.engine, &self.vk, &airs()?)?,
        };
        Ok(self)
    }

    /// Verify `proof` as a proof of exactly `statement`.
    pub fn verify(&self, proof: &Proof<SC>, statement: &ExpectedStatement) -> Result<(), VerifyError> {
        self.check_statement(proof, statement)?;
        self.engine.verify(&self.vk, proof).map_err(|e| VerifyError::Proof(e.to_string()))
    }

    /// [`Self::verify`] for proof bytes off the wire.
    pub fn verify_bytes(&self, bytes: &[u8], statement: &ExpectedStatement) -> Result<(), VerifyError> {
        self.verify_bytes_with(bytes, statement, self.prep.as_ref())
    }

    /// [`Self::verify_bytes`] against the preprocessed tree `prep` instead of `self.prep`.
    pub fn verify_bytes_with(
        &self,
        bytes: &[u8],
        statement: &ExpectedStatement,
        prep: Option<&crate::wire::Prep>,
    ) -> Result<(), VerifyError> {
        let public_values = expected_public_values(&self.program, &self.names, self.extra_airs, statement)?;
        let wire = crate::wire::decode(&self.engine, &self.vk, bytes, public_values, prep, self.encoding)
            .map_err(|e| VerifyError::Proof(format!("proof decode: {e}")))?;
        self.check_statement(&wire.proof, statement)?;
        crate::wire::verify(&self.engine, &self.vk, &wire, prep).map_err(VerifyError::Proof)
    }

    /// [`Self::verify_bytes_with`], returning the proof with every opening the bytes leave out
    /// filled in: the proof as the plain verifier of the key takes it.
    pub fn full_proof_with(
        &self,
        bytes: &[u8],
        statement: &ExpectedStatement,
        prep: Option<&crate::wire::Prep>,
    ) -> Result<Proof<SC>, VerifyError> {
        let public_values = expected_public_values(&self.program, &self.names, self.extra_airs, statement)?;
        let wire = crate::wire::decode(&self.engine, &self.vk, bytes, public_values, prep, self.encoding)
            .map_err(|e| VerifyError::Proof(format!("proof decode: {e}")))?;
        self.check_statement(&wire.proof, statement)?;
        let proof = crate::wire::expand(&self.engine, &self.vk, &wire, prep).map_err(VerifyError::Proof)?;
        self.engine.verify(&self.vk, &proof).map_err(|e| VerifyError::Proof(e.to_string()))?;
        Ok(proof)
    }

    /// Wire bytes of a proof that verifies under this key.
    pub fn encode(&self, proof: &Proof<SC>) -> Result<Vec<u8>, String> {
        crate::wire::encode(&self.engine, &self.vk, proof, self.prep.as_ref(), self.encoding)
    }

    fn check_statement(&self, proof: &Proof<SC>, statement: &ExpectedStatement) -> Result<(), VerifyError> {
        // The pinned key's AIR list is the required set, whatever the proof or key flags say.
        required_airs(&self.vk)?;
        if proof.trace_vdata.len() != self.vk.inner.per_air.len() {
            return Err(VerifyError::AirAbsent { air: proof.trace_vdata.len().min(self.vk.inner.per_air.len()) });
        }
        if let Some(air) = proof.trace_vdata.iter().position(Option::is_none) {
            return Err(VerifyError::AirAbsent { air });
        }
        let expected = expected_public_values(&self.program, &self.names, self.extra_airs, statement)?;
        if proof.public_values.len() != expected.len() {
            return Err(VerifyError::PublicValuesMismatch { air: expected.len() });
        }
        for (i, (got, want)) in proof.public_values.iter().zip(&expected).enumerate() {
            if got != want {
                return Err(VerifyError::PublicValuesMismatch { air: i });
            }
        }
        Ok(())
    }
}

/// Refuses a key in which any AIR is optional.
pub fn required_airs(vk: &MultiStarkVerifyingKey<SC>) -> Result<(), VerifyError> {
    match vk.inner.per_air.iter().position(|a| !a.is_required) {
        Some(air) => Err(VerifyError::OptionalAir { air }),
        None => Ok(()),
    }
}
