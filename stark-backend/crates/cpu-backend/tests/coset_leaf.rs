//! z0 fork: Merkle leaves as a proof parameter. Proofs with row and with coset leaves verify on
//! both engines, the leaf mode is bound to the key, and a changed opening is refused.
//! Run with `--features pq128`.
#![cfg(feature = "pq128")]

use openvm_stark_backend::{
    p3_field::PrimeCharacteristicRing,
    test_utils::{InteractionsFixture11, TestFixture},
    MerkleLeaf, StarkEngine,
};
use openvm_stark_sdk::config::pq::{pq_app_params, Pq128InnerConfig, PqCpuEngine, PqRefEngine};

type SC = Pq128InnerConfig;

#[test]
fn both_leaf_modes_prove_and_verify_on_both_engines() {
    let mut keys = Vec::new();
    for leaf in [MerkleLeaf::Row, MerkleLeaf::Coset] {
        let params = pq_app_params(16).unwrap().with_leaf(leaf);
        let cpu = PqCpuEngine::<SC>::new(params.clone());
        let reference = PqRefEngine::<SC>::new(params);
        let (vk, proof) = InteractionsFixture11.keygen_and_prove(&cpu);
        assert_eq!(vk.inner.params.whir.leaf, leaf);
        cpu.verify(&vk, &proof).expect("optimized proof, optimized verifier");
        reference.verify(&vk, &proof).expect("optimized proof, reference verifier");
        let (ref_vk, ref_proof) = InteractionsFixture11.keygen_and_prove(&reference);
        assert_eq!(ref_vk.pre_hash, vk.pre_hash);
        cpu.verify(&vk, &ref_proof).expect("reference proof, optimized verifier");

        let mut bad = proof.clone();
        bad.whir_proof.initial_round_opened_rows[0][0][1][0] += <SC as openvm_stark_backend::StarkProtocolConfig>::F::ONE;
        assert!(cpu.verify(&vk, &bad).is_err(), "changed opened row");
        let mut bad = proof.clone();
        bad.whir_proof.codeword_opened_values[0][0][1] += <SC as openvm_stark_backend::StarkProtocolConfig>::EF::ONE;
        assert!(cpu.verify(&vk, &bad).is_err(), "changed codeword value");
        keys.push((vk, proof));
    }
    let (row, coset) = (&keys[0], &keys[1]);
    // The leaf mode changes the key's pre-hash, so a proof is checked only under its own mode.
    assert_ne!(row.0.pre_hash, coset.0.pre_hash);
    let cpu = PqCpuEngine::<SC>::new(pq_app_params(16).unwrap());
    assert!(cpu.verify(&row.0, &coset.1).is_err());
    assert!(cpu.verify(&coset.0, &row.1).is_err());
}
