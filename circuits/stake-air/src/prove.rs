//! Keygen once, prove many: the proving key of a relation depends only on its fixed program, so
//! a prover (and the differential tests) generate it once and reuse it for every witness.

use std::panic::{catch_unwind, AssertUnwindSafe};

use openvm_stark_backend::{
    keygen::types::{MultiStarkProvingKey, MultiStarkVerifyingKey},
    p3_matrix::dense::RowMajorMatrix,
    proof::Proof,
    prover::{AirProvingContext, DeviceDataTransporter, ProvingContext},
    AirRef, StarkEngine,
};
use payment_air::{
    program::Program,
    verifier::{shape_airs, ShapeVerifier},
    Engine, F, SC,
};

pub const LOG_STACKED: usize = 20;

pub struct Keys {
    pub pk: MultiStarkProvingKey<SC>,
    pub vk: MultiStarkVerifyingKey<SC>,
}

impl Keys {
    pub fn new(airs: &[AirRef<SC>]) -> Self {
        let (pk, vk) = payment_air::keygen(&payment_air::engine(LOG_STACKED), airs);
        Self { pk, vk }
    }

    /// Prove the traces (in AIR order). Panics inside the backend (inconsistent traces) are
    /// returned as errors: a refusal.
    pub fn prove(&self, traces: Vec<(RowMajorMatrix<F>, Vec<F>)>) -> Result<Proof<SC>, String> {
        let engine = payment_air::engine(LOG_STACKED);
        catch_unwind(AssertUnwindSafe(|| {
            let d_pk = engine.device().transport_pk_to_device(&self.pk);
            let ctx = ProvingContext::new(traces.into_iter().map(|(t, pv)| AirProvingContext::simple(t, pv)).enumerate().collect());
            engine.prove(&d_pk, ctx).map_err(|e| format!("prover: {e:?}"))
        }))
        .map_err(|_| "prover panicked".to_string())?
    }

    /// A shape verifier with this verifying key (the AIR names come from the program).
    pub fn shape_verifier(&self, engine: Engine, program: &Program, n_extra: usize) -> ShapeVerifier {
        let (_, names) = shape_airs(program);
        ShapeVerifier { engine, vk: self.vk.clone(), program: program.clone(), names, extra_airs: n_extra, prep: None, encoding: Default::default() }
    }
}

/// Encoded proof bytes (what a transaction carries).
pub fn encode_proof(p: &Proof<SC>) -> Vec<u8> {
    use openvm_stark_backend::codec::Encode;
    p.encode_to_vec().expect("proof encodes")
}

pub fn decode_proof(b: &[u8]) -> Result<Proof<SC>, String> {
    use openvm_stark_backend::codec::Decode;
    Proof::<SC>::decode_from_bytes(b).map_err(|e| e.to_string())
}
