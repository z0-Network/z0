//! Proof bytes on the wire. In the `pqzk` suite: the engine's encoding without the Merkle siblings
//! a verifier computes itself and without the openings of the shared preprocessed commitment
//! and the column openings of the preprocessed traces (a verifier rebuilds that commitment from
//! the shape's AIRs and evaluates the traces) and without the public values
//! (rebuilt from the statement) and without the query indices (sampled by the verifier), field
//! elements packed at 31 bits (engine feature
//! `packed-proof`). Suite `pa2-d2n-pqzk` sends the same content in the engine's dense form:
//! varint length words and one stream of field elements in base-p blocks. The upstream build has
//! none of this and carries the engine's plain encoding.

use openvm_stark_backend::proof::Proof;

use crate::SC;

/// A decoded proof and, in the `pqzk` suite, the openings filled in during verification.
pub struct WireProof {
    pub proof: Proof<SC>,
    #[cfg(feature = "pqzk")]
    openings: openvm_stark_backend::pruned_paths::Openings<SC>,
}

pub use imp::{decode, encode, expand, prep_tree, prep_tree_cached, verify, Prep};

/// Largest proof the pruned decoder takes: the node limit of a payment proof
/// (`PAYMENT_PROOF_BYTES`). A dense proof must expand to no more than this.
pub const MAX_PROOF_BYTES: usize = 28 << 20;

/// Byte form of the proofs of a suite.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Encoding {
    /// the launch form: 4-byte length words, elements packed at 31 bits run by run
    #[default]
    Pruned,
    /// varint length words, one base-p element stream (`pa2-d2n-pqzk`)
    Dense,
}

impl Encoding {
    /// The byte form of the suites of key mode `mode`.
    pub fn of(mode: crate::payment::KeyMode) -> Self {
        match mode {
            crate::payment::KeyMode::D2N => Encoding::Dense,
            _ => Encoding::Pruned,
        }
    }
}

#[cfg(feature = "pqzk")]
mod imp {
    use openvm_stark_backend::{
        dense_wire::{self, Layout},
        keygen::types::MultiStarkVerifyingKey,
        proof::{Proof, WhirProof},
        pruned_paths,
        verifier::{batch_constraints::PrepFill, verify_filled, verify_filled_prep, verify_queries},
        AirRef, StarkEngine, StarkProtocolConfig,
    };

    use super::{Encoding, WireProof};
    use crate::{Engine, F, SC};

    /// The shared preprocessed commitment of a key, rebuilt by the verifier.
    pub type Prep = pruned_paths::PrepTree<SC>;

    /// Rebuilds the preprocessed commitment of `vk` from `airs`; refused unless the root is the
    /// key's. `None` for a key without preprocessed traces.
    pub fn prep_tree(engine: &Engine, vk: &MultiStarkVerifyingKey<SC>, airs: &[AirRef<SC>]) -> Result<Option<Prep>, String> {
        Prep::from_airs(engine.config(), vk, airs)
    }

    /// [`prep_tree`] through the cache file `cache` (see `prep_cache`).
    pub fn prep_tree_cached(
        engine: &Engine,
        vk: &MultiStarkVerifyingKey<SC>,
        airs: impl FnOnce() -> Result<Vec<AirRef<SC>>, String>,
        cache: &std::path::Path,
    ) -> Result<Option<Prep>, String> {
        crate::prep_cache::load_or_build(engine, vk, airs, cache)
    }

    /// Wire bytes in the form `enc` of a proof that verifies under `vk`.
    pub fn encode(
        engine: &Engine,
        vk: &MultiStarkVerifyingKey<SC>,
        proof: &Proof<SC>,
        prep: Option<&Prep>,
        enc: Encoding,
    ) -> Result<Vec<u8>, String> {
        let queries = verify_queries(engine.config(), vk, proof, &mut engine.initial_transcript())
            .map_err(|e| format!("verifier: {e}"))?;
        let leaf = engine.config().params().whir.leaf;
        let bytes =
            pruned_paths::encode(proof, engine.config().hasher(), leaf, &queries, prep).map_err(|e| e.to_string())?;
        match enc {
            Encoding::Pruned => Ok(bytes),
            Encoding::Dense => dense_wire::compress(&bytes, Layout::P24_D10, prep.is_some()).map_err(|e| e.to_string()),
        }
    }

    /// The proof of `bytes` (form `enc`) with the public values the verifier rebuilt from the
    /// statement (the key gives the shape of a Keccak GKR section).
    pub fn decode(
        engine: &Engine,
        vk: &MultiStarkVerifyingKey<SC>,
        bytes: &[u8],
        public_values: Vec<Vec<F>>,
        prep: Option<&Prep>,
        enc: Encoding,
    ) -> Result<WireProof, String> {
        let leaf = engine.config().params().whir.leaf;
        let expanded;
        let bytes = match enc {
            Encoding::Pruned => bytes,
            Encoding::Dense => {
                expanded = dense_wire::expand(bytes, Layout::P24_D10, prep.is_some(), crate::wire::MAX_PROOF_BYTES).map_err(|e| e.to_string())?;
                &expanded
            }
        };
        let (proof, openings) = pruned_paths::decode_with_links::<SC>(bytes, public_values, leaf, prep, Some(&vk.inner))
            .map_err(|e| e.to_string())?;
        Ok(WireProof { proof, openings })
    }

    /// Verifies the proof, filling in its openings at the indices the verifier samples. Every
    /// sibling on the wire must be used, so one proof has one encoding.
    pub fn verify(
        engine: &Engine,
        vk: &MultiStarkVerifyingKey<SC>,
        wire: &WireProof,
        prep: Option<&Prep>,
    ) -> Result<(), String> {
        let hasher = engine.config().hasher();
        let mut fill = |round: usize, indices: &[u64], w: &mut _| wire.openings.fill(hasher, prep, round, indices, w);
        let mut ts = engine.initial_transcript();
        let Some(prep) = prep else {
            return verify_filled(engine.config(), vk, &wire.proof, &mut ts, &mut fill).map_err(|e| e.to_string());
        };
        let l_skip = vk.inner.params.l_skip;
        let mut columns =
            |rs: &[crate::EF], airs: &[usize], _: &[isize], o: &mut [Vec<Vec<crate::EF>>]| prep.fill_openings(l_skip, rs, airs, o);
        let mut columns = PrepFill { fill: &mut columns, filled: None };
        verify_filled_prep(engine.config(), vk, &wire.proof, &mut ts, &mut fill, &mut columns).map_err(|e| e.to_string())
    }

    /// [`verify`], returning the proof with the openings filled in: the rows and paths of every
    /// WHIR query and the column openings of the preprocessed traces.
    pub fn expand(
        engine: &Engine,
        vk: &MultiStarkVerifyingKey<SC>,
        wire: &WireProof,
        prep: Option<&Prep>,
    ) -> Result<Proof<SC>, String> {
        let hasher = engine.config().hasher();
        let mut proof = wire.proof.clone();
        let mut whir = None;
        let mut fill = |round: usize, indices: &[u64], w: &mut WhirProof<SC>| {
            wire.openings.fill(hasher, prep, round, indices, w)?;
            whir = Some(w.clone());
            Ok(())
        };
        let mut ts = engine.initial_transcript();
        match prep {
            None => verify_filled(engine.config(), vk, &wire.proof, &mut ts, &mut fill).map_err(|e| e.to_string())?,
            Some(prep) => {
                let l_skip = vk.inner.params.l_skip;
                let mut columns =
                    |rs: &[crate::EF], airs: &[usize], _: &[isize], o: &mut [Vec<Vec<crate::EF>>]| prep.fill_openings(l_skip, rs, airs, o);
                let mut columns = PrepFill { fill: &mut columns, filled: None };
                verify_filled_prep(engine.config(), vk, &wire.proof, &mut ts, &mut fill, &mut columns).map_err(|e| e.to_string())?;
                proof.batch_constraint_proof.column_openings = columns.filled.ok_or("no column openings")?;
            }
        }
        proof.whir_proof = whir.ok_or("no WHIR openings")?;
        Ok(proof)
    }
}

#[cfg(not(feature = "pqzk"))]
mod imp {
    use openvm_stark_backend::{
        codec::Encode,
        keygen::types::MultiStarkVerifyingKey,
        proof::Proof,
        AirRef, StarkEngine,
    };

    use super::{Encoding, WireProof};
    use crate::{Engine, F, SC};

    /// The upstream build sends every opening.
    pub enum Prep {}

    pub fn prep_tree(_engine: &Engine, _vk: &MultiStarkVerifyingKey<SC>, _airs: &[AirRef<SC>]) -> Result<Option<Prep>, String> {
        Ok(None)
    }

    pub fn prep_tree_cached(
        _engine: &Engine,
        _vk: &MultiStarkVerifyingKey<SC>,
        _airs: impl FnOnce() -> Result<Vec<AirRef<SC>>, String>,
        _cache: &std::path::Path,
    ) -> Result<Option<Prep>, String> {
        Ok(None)
    }

    /// The upstream build has one byte form.
    pub fn encode(
        engine: &Engine,
        vk: &MultiStarkVerifyingKey<SC>,
        proof: &Proof<SC>,
        _prep: Option<&Prep>,
        _enc: Encoding,
    ) -> Result<Vec<u8>, String> {
        engine.verify(vk, proof).map_err(|e| format!("verifier: {e}"))?;
        proof.encode_to_vec().map_err(|e| e.to_string())
    }

    pub fn decode(
        _engine: &Engine,
        vk: &MultiStarkVerifyingKey<SC>,
        bytes: &[u8],
        _public_values: Vec<Vec<F>>,
        _prep: Option<&Prep>,
        _enc: Encoding,
    ) -> Result<WireProof, String> {
        Ok(WireProof { proof: Proof::<SC>::decode_from_bytes_using_vk(&vk.inner, bytes).map_err(|e| e.to_string())? })
    }

    pub fn verify(
        engine: &Engine,
        vk: &MultiStarkVerifyingKey<SC>,
        wire: &WireProof,
        _prep: Option<&Prep>,
    ) -> Result<(), String> {
        engine.verify(vk, &wire.proof).map_err(|e| e.to_string())
    }

    /// The upstream proof is whole on the wire.
    pub fn expand(
        engine: &Engine,
        vk: &MultiStarkVerifyingKey<SC>,
        wire: &WireProof,
        prep: Option<&Prep>,
    ) -> Result<Proof<SC>, String> {
        verify(engine, vk, wire, prep)?;
        Ok(wire.proof.clone())
    }
}
