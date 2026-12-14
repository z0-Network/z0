//! z0 fork: WHIR parameters per round, and the estimate on refereed bounds.
//!   cargo test --release -p openvm-stark-sdk --features pq128 --test pq_tuned_preset -- --nocapture
#![cfg(feature = "pq128")]

use openvm_stark_backend::{
    p3_field::{PrimeCharacteristicRing, PrimeField32},
    soundness::{
        pq::{PqEstimate, PqTarget, PqWorkload},
        GapBound,
    },
    test_utils::{FibFixture, TestFixture},
    StarkEngine, SystemParams, WhirProximityStrategy,
};
use openvm_stark_sdk::config::pq::{
    estimate, p24_hash_spec, pq_app_params_fold2_list, pq_app_params_tuned, refereed_estimate,
    whir_round_query_bits, Ef10, Pq128InnerConfig, PqRefEngine, WhirTuning, F, PQ_LIST_M,
};

type SC = Pq128InnerConfig;

fn queries(p: &SystemParams) -> Vec<usize> {
    p.whir.rounds.iter().map(|r| r.num_queries).collect()
}

fn launch_estimate(p: &SystemParams, bound: GapBound) -> PqEstimate {
    PqEstimate::estimate_with_bound(
        bound,
        p,
        F::ORDER_U32 as f64,
        10,
        p24_hash_spec(),
        PqWorkload::app_family(p),
        PqTarget::QROM_128,
    )
}

/// The candidates of the parameter study.
const CANDIDATES: [(&str, WhirTuning, [usize; 5]); 3] = [
    (
        "a",
        WhirTuning { log_stacked_height: 20, log_blowup: 2, k: 2, log_final_poly_len: 10, first: 5, rest: 16, w_stack: 256 },
        [303, 180, 134, 107, 89],
    ),
    (
        "b",
        WhirTuning { log_stacked_height: 22, log_blowup: 2, k: 3, log_final_poly_len: 10, first: 3, rest: 6, w_stack: 256 },
        [336, 139, 91, 68, 0],
    ),
    (
        "c",
        WhirTuning { log_stacked_height: 21, log_blowup: 3, k: 3, log_final_poly_len: 10, first: 3, rest: 6, w_stack: 256 },
        [205, 110, 78, 60, 0],
    ),
];

#[test]
fn launch_figure_in_the_old_mode() {
    let p = pq_app_params_fold2_list(20, PQ_LIST_M).unwrap();
    assert_eq!(queries(&p), [315, 197, 143, 113, 93]);
    let e = estimate::<SC>(&p, PqWorkload::app_family(&p), PqTarget::QROM_128);
    assert!(e.meets_target(), "{e}");
    assert!((e.rbr_bits - 261.4736).abs() < 1e-3, "{}", e.rbr_bits);
    assert!((e.security_bits - 128.7368).abs() < 1e-3, "{}", e.security_bits);
    let b = launch_estimate(&p, GapBound::Bchks25);
    assert_eq!(e.rbr_bits.to_bits(), b.rbr_bits.to_bits());
    assert_eq!(e.whir_bits.to_bits(), b.whir_bits.to_bits());
    assert_eq!(e.logup_bits.to_bits(), b.logup_bits.to_bits());
    assert_eq!(e.security_bits.to_bits(), b.security_bits.to_bits());

    // the same queries as one per-round strategy, and the refereed figure of the launch set
    let t = pq_app_params_tuned(WhirTuning::LAUNCH).unwrap();
    assert_eq!(queries(&t), queries(&p));
    assert_eq!(t.whir.proximity, WhirProximityStrategy::PerRound { first: 4, rest: 4 });
    let r = launch_estimate(&p, GapBound::Bciks20);
    assert!(!r.meets_target());
    assert!((r.security_bits - 116.74).abs() < 0.05, "{}", r.security_bits);
    eprintln!("launch: BCHKS25 {:.2} bits, refereed {:.2} bits", e.security_bits, r.security_bits);
}

#[test]
fn candidates_meet_the_target_with_fewer_queries() {
    let launch = pq_app_params_fold2_list(20, PQ_LIST_M).unwrap();
    let launch_total: usize = queries(&launch).iter().sum();
    for (name, t, q) in CANDIDATES {
        let p = pq_app_params_tuned(t).unwrap_or_else(|e| panic!("candidate {name}: {e}"));
        let want: Vec<usize> = q.iter().copied().filter(|&x| x > 0).collect();
        assert_eq!(queries(&p), want, "candidate {name}");
        assert!(whir_round_query_bits(&p).iter().all(|&b| b >= 261.0));
        assert!(queries(&p).iter().sum::<usize>() < launch_total);
        let e = estimate::<SC>(&p, openvm_stark_sdk::config::pq::tuned_workload(&p), PqTarget::QROM_128);
        let r = refereed_estimate(&p);
        assert!(e.security_bits >= 128.0);
        eprintln!(
            "candidate {name} {t:?}: queries {:?}, BCHKS25 {:.2} bits (rbr {:.2}), refereed {:.2} bits",
            queries(&p),
            e.security_bits,
            e.rbr_bits,
            r.security_bits
        );
    }
}

#[test]
fn tuned_sets_below_target_are_refused() {
    // round 0 at multiplicity 16 needs more than the BCHKS25 batching term allows at 2^20
    let t = WhirTuning { first: 16, ..WhirTuning::LAUNCH };
    assert!(pq_app_params_tuned(t).is_err());
    // rate 1/16 at multiplicity 8 in round 0
    let t = WhirTuning { log_blowup: 4, first: 8, ..WhirTuning::LAUNCH };
    assert!(pq_app_params_tuned(t).is_err());
}

#[test]
fn tuned_proofs_verify_and_are_bound_to_their_parameters() {
    let t = WhirTuning { log_stacked_height: 14, log_blowup: 3, k: 3, log_final_poly_len: 8, first: 3, rest: 6, w_stack: 256 };
    let engine = PqRefEngine::<SC>::new(pq_app_params_tuned(t).unwrap());
    let (vk, proof) = FibFixture::new(0, 1, 1 << 6).keygen_and_prove(&engine);
    engine.verify(&vk, &proof).expect("tuned proof verifies");
    let mut bad = proof.clone();
    bad.whir_proof.codeword_opened_values[0][0][0] += Ef10::ONE;
    assert!(engine.verify(&vk, &bad).is_err());
    let mut bad = proof.clone();
    bad.whir_proof.initial_round_opened_rows[0][0][0][0] += F::ONE;
    assert!(engine.verify(&vk, &bad).is_err());
    let launch = PqRefEngine::<SC>::new(pq_app_params_fold2_list(14, PQ_LIST_M).unwrap());
    let (vk2, _) = FibFixture::new(0, 1, 1 << 6).keygen_and_prove(&launch);
    assert!(launch.verify(&vk2, &proof).is_err(), "a tuned proof is not a launch proof");
}
