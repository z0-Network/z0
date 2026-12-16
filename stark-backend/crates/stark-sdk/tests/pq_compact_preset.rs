//! z0 fork, M5 (plan 13.14, option b4): the size-tuned PQ app preset.
//!   cargo test --release -p openvm-stark-sdk --features pq128 --test pq_compact_preset -- --nocapture
#![cfg(feature = "pq128")]

use openvm_stark_backend::{
    codec::Encode,
    soundness::pq::{PqTarget, PqWorkload},
    test_utils::{FibFixture, InteractionsFixture11, TestFixture},
    StarkEngine,
};
use openvm_stark_backend::WhirProximityStrategy;
use openvm_stark_sdk::config::pq::{
    estimate, pq_app_params, pq_app_params_compact, pq_recursion_params, pq_root_params,
    rom_app_params, Pq128InnerConfig, Pq128RootConfig, PqRefEngine, PQ_COMPACT_LOG_BLOWUP,
    PQ_COMPACT_LOG_FINAL_POLY_LEN,
};

/// Every PQ preset uses unique decoding: the list-decoding (Johnson-regime) analysis rests on an
/// unrefereed MCA bound.
#[test]
fn pq_presets_use_unique_decoding() {
    let presets = [
        pq_app_params(20).unwrap(),
        pq_app_params(12).unwrap(),
        pq_app_params_compact(23).unwrap(),
        pq_app_params_compact(12).unwrap(),
        pq_recursion_params(4, 17, 2048).unwrap(),
        pq_root_params().unwrap(),
        rom_app_params(20).unwrap(),
    ];
    for p in presets {
        assert_eq!(p.whir.proximity, WhirProximityStrategy::UniqueDecoding, "{p:?}");
    }
}

#[test]
fn compact_preset_meets_target_with_fewer_queries() {
    for lsh in [12usize, 20, 22, 23, 24] {
        let p = pq_app_params_compact(lsh).expect("compact preset");
        assert_eq!(p.log_blowup, PQ_COMPACT_LOG_BLOWUP);
        assert_eq!(
            p.logup.pow_bits + p.whir.mu_pow_bits + p.whir.folding_pow_bits + p.whir.query_phase_pow_bits,
            0
        );
        let e = estimate::<Pq128InnerConfig>(&p, PqWorkload::app_family(&p), PqTarget::QROM_128);
        assert!(e.meets_target(), "{e}");
        let compact: Vec<usize> = p.whir.rounds.iter().map(|r| r.num_queries).collect();
        let speed = pq_app_params(lsh).unwrap();
        let base: Vec<usize> = speed.whir.rounds.iter().map(|r| r.num_queries).collect();
        eprintln!(
            "log stacked height {lsh}: compact queries {compact:?} (sum {}), speed preset {base:?} (sum {}); RBR {:.1}",
            compact.iter().sum::<usize>(),
            base.iter().sum::<usize>(),
            e.rbr_bits
        );
        assert!(compact.iter().sum::<usize>() < base.iter().sum::<usize>());
        assert!(compact[0] < base[0]);
    }
    let _ = PQ_COMPACT_LOG_FINAL_POLY_LEN;
}

#[test]
fn compact_preset_proves_and_verifies() {
    let params = pq_app_params_compact(12).unwrap();
    let engine = PqRefEngine::<Pq128RootConfig>::new(params);
    for (vk, proof) in [
        FibFixture::new(0, 1, 1 << 6).keygen_and_prove(&engine),
        InteractionsFixture11.keygen_and_prove(&engine),
    ] {
        engine.verify(&vk, &proof).expect("compact-preset proof verifies");
        eprintln!("compact preset toy proof: {} bytes", proof.encode_to_vec().unwrap().len());
    }
}
