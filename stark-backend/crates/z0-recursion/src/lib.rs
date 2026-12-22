//! z0 fork, M5: the recursion / aggregation root circuit (plan `docs/zk-engine-plan.md` 13.14).
//!
//! The root proves "these app proofs verify under the pinned app verifying keys" by running the
//! SWIRL verifier for BabyBear^10 / Poseidon2-24 inside AIRs. One node circuit serves both uses:
//! a tree of one leaf (one root per transaction) and a block aggregation tree (13.14).
//!
//! The circuit is built for one proof shape, so everything that depends only on the shape (which
//! rows hash what, the transcript's operation sequence, path depths, round and query numbers) is
//! preprocessed; proof data is witness, and components exchange values over LogUp buses.
//!
//! Components so far (13.14 "Implementation order", step 1):
//! * [`poseidon2_24`]: the Poseidon2-BabyBear-24 sponge (leaf hashing and node compression of the
//!   inner Merkle trees), equal to the native `hasher_p24::P24Sponge`.
//! * [`ef10`]: BabyBear^10 arithmetic (multiplication modulo `X^10 - 11`; division and inversion
//!   by witness) as constraint helpers, and the mul-add AIR.
//! * [`transcript`]: the duplex-sponge Fiat-Shamir transcript, equal to the native
//!   `P24DuplexSponge`; every observed and sampled value is offered on a lookup bus.
//! * [`merkle`]: Merkle path verification, equal to the native `merkle_verify`.
//! * [`whir`]: the WHIR transcript layout, a replay of the native `verify_whir` (the witness
//!   generator) and the AIRs of its round logic.
//! * [`whir_final`]: the final WHIR check (coefficient table, Horner evaluations, per-point `eq`
//!   terms, the multilinear evaluation).
//! * [`whir_hash`]: the hashing side of WHIR (leaf hashes of the opened rows and values, coset
//!   compression, binding of the Merkle paths to the query indices and commitments).
//! * [`stack`], [`stack_final`]: the stacked reduction (transcript layout, the batching of the
//!   column opening claims with `lambda`, the univariate round, the sumcheck rounds through
//!   `whir::WhirSumcheckAir`, and the final sum as a generated program).
//! * [`gkr`]: the GKR verifier of the LogUp fractional sumcheck.
//! * [`batch`], [`batch_final`]: batch constraints (per-trace terms, univariate round, sumcheck
//!   rounds, and the final evaluation of the app AIRs constraints and interactions as a program
//!   generated from the verifying key).
//! * [`program`]: straight-line arithmetic programs over BabyBear^10 and the AIR proving them.
//! * [`preamble`]: the transcript preamble (vk pre-hash, shape constants, public values) bound
//!   to the circuit and its public values.
//!
//! * [`stacked`]: one set of AIRs for the verifier circuits of many proofs of one shape.
//! * [`circuit`]: leaf, node and root circuits, their witnesses and proving contexts.
//! * [`digest`]: the public values of a verifier circuit as one Poseidon2 digest.
//! * [`root`]: the native verifier of a root proof against the payments of a block.
//! * [`mixed`]: trees over proofs of several shapes, one subtree per shape, and their verifier.
//! * [`tree`]: node and root parameters, the provers of whole trees, root keys per depth.
//!
//! * [`zk`]: the ZK layer of the inner proof (ZK-GKR, masked sumchecks, blinded claims, mask
//!   and `R` columns), with the feature `zk-inner`, for inner proofs whose parameters are not
//!   `plain`.
//! * [`keccak`]: the Keccak GKR of keys with linked AIRs (feature `keccak-gkr`, payment suites
//!   3 and 4), as gates of the stacked reduction's final program.
//!
//! Together these are the whole native verifier of a proof, bound to one transcript and to the
//! app verifying key and public values (`tests/verifier_circuit.rs`, which also proves the
//! verifier circuit of a node proof: two levels; `tests/zk_leaf.rs` for a proof with the ZK
//! layer). Not yet: k proofs in one node and the batch format.

pub mod batch;
pub mod batch_final;
pub mod circuit;
pub mod digest;
pub mod epoch;
pub mod ef10;
pub mod gkr;
pub mod keccak;
pub mod merkle;
pub mod mixed;
pub mod poseidon2_24;
pub mod preamble;
pub mod program;
pub mod root;
pub mod stack;
pub mod stack_final;
pub mod stacked;
pub mod transcript;
pub mod tree;
pub mod whir;
pub mod whir_final;
pub mod whir_hash;
pub mod zk;

pub use poseidon2_24::MAX_CONSTRAINT_DEGREE;

/// `params` with the constraint degree this crate needs: the proof system that proves the circuit
/// must allow [`MAX_CONSTRAINT_DEGREE`] (the Poseidon2 S-box as one constraint).
pub fn circuit_params(mut params: openvm_stark_backend::SystemParams) -> openvm_stark_backend::SystemParams {
    params.max_constraint_degree = params.max_constraint_degree.max(MAX_CONSTRAINT_DEGREE);
    params
}

/// Whether an inner proof under `params` carries the ZK layer, which the circuit then checks.
/// Parameters not marked plain need a build with the feature `zk-inner`; without it they are
/// refused, so a key with the ZK layer is never checked as plain.
pub fn inner_zk(params: &openvm_stark_backend::SystemParams) -> Result<bool, ZkKeyWithoutZkInner> {
    if params.plain {
        Ok(false)
    } else if cfg!(feature = "zk-inner") {
        Ok(true)
    } else {
        Err(ZkKeyWithoutZkInner)
    }
}

/// A key with the ZK layer in a build without the feature `zk-inner`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZkKeyWithoutZkInner;

impl core::fmt::Display for ZkKeyWithoutZkInner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a key with the ZK layer needs a build with the feature zk-inner")
    }
}

/// `params` as this build checks them in an inner proof: unchanged with `zk-inner`, marked plain
/// without it.
pub fn inner_params(params: openvm_stark_backend::SystemParams) -> openvm_stark_backend::SystemParams {
    if cfg!(feature = "zk-inner") {
        params
    } else {
        params.with_plain()
    }
}

/// Where to cut a table whose items need `rows[i]` rows each, so that two tables of power-of-two
/// heights hold fewer rows than one: the items before the returned index fill at most half of
/// the single table's height and the rest fits a quarter. `None` if one table is at least three
/// quarters full or no such cut exists.
pub fn split_point(rows: &[usize]) -> Option<usize> {
    let total: usize = rows.iter().sum();
    let single = total.next_power_of_two();
    if total == 0 || 4 * total > 3 * single {
        return None;
    }
    let (mut cut, mut first) = (0, 0);
    while cut < rows.len() && first + rows[cut] <= single / 2 {
        first += rows[cut];
        cut += 1;
    }
    (cut > 0 && cut < rows.len() && total - first <= single / 4).then_some(cut)
}

/// The rows `rows` of a trace as a trace of their own, padded with zero rows to a power of two.
/// For tables whose rows (or blocks of rows) do not depend on their neighbours and whose zero
/// preprocessed rows are inactive: a part of such a table is a table.
pub fn rows_part(
    m: &openvm_stark_backend::p3_matrix::dense::RowMajorMatrix<p3_baby_bear::BabyBear>,
    rows: core::ops::Range<usize>,
) -> openvm_stark_backend::p3_matrix::dense::RowMajorMatrix<p3_baby_bear::BabyBear> {
    use openvm_stark_backend::p3_field::PrimeCharacteristicRing;
    let w = m.width;
    let mut values = vec![p3_baby_bear::BabyBear::ZERO; rows.len().max(1).next_power_of_two() * w];
    values[..rows.len() * w].copy_from_slice(&m.values[rows.start * w..rows.end * w]);
    openvm_stark_backend::p3_matrix::dense::RowMajorMatrix::new(values, w)
}
