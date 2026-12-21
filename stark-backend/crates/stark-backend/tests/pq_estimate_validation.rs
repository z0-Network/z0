//! Pure parameter/report validation for the conditional estimator; no proving or RNG.
//! Passing these checks does not establish the quantum security of the protocol.
#![cfg(feature = "pq128")]

use openvm_stark_backend::{
    interaction::LogUpSecurityParameters,
    soundness::pq::{PqEstimate, PqHashSpec, PqTarget, PqWorkload},
    SystemParams, WhirConfig, WhirProximityStrategy, WhirRoundConfig,
};

const BASE_FIELD_ORDER: f64 = 2_013_265_921.0;

fn params() -> SystemParams {
    SystemParams {
        l_skip: 1,
        n_stack: 3,
        w_stack: 2,
        log_blowup: 2,
        whir: WhirConfig {
            k: 1,
            rounds: vec![WhirRoundConfig { num_queries: 512 }; 4],
            mu_pow_bits: 0,
            query_phase_pow_bits: 0,
            folding_pow_bits: 0,
            proximity: WhirProximityStrategy::UniqueDecoding,
            leaf: openvm_stark_backend::MerkleLeaf::Row,
        },
        logup: LogUpSecurityParameters {
            max_interaction_count: 1024,
            log_max_message_length: 4,
            pow_bits: 0,
        },
        max_constraint_degree: 3,
        plain: false,
    }
}

fn hash() -> PqHashSpec {
    PqHashSpec {
        merkle_hash: "conditional-test-hash".into(),
        merkle_digest_bits: 512.0,
        transcript: "conditional-test-sponge".into(),
        transcript_capacity_bits: 512.0,
    }
}

fn workload() -> PqWorkload {
    PqWorkload {
        max_constraints_per_air: 4,
        num_airs: 2,
        max_constraint_degree: 3,
        max_log_trace_height: 4,
        num_trace_columns: 4,
        num_stacked_columns: 2,
        n_logup: 3,
    }
}

fn estimate() -> PqEstimate {
    PqEstimate::estimate(
        &params(),
        BASE_FIELD_ORDER,
        10,
        hash(),
        workload(),
        PqTarget::QROM_128,
    )
}

fn assert_refused(mut estimate: PqEstimate, reason: &str) {
    estimate.failures.clear();
    assert!(
        !estimate.meets_target(),
        "cleared diagnostics passed: {reason}"
    );
    assert!(format!("{estimate}").contains("BELOW TARGET"));
    let error = estimate
        .check()
        .expect_err("invalid report must be refused");
    assert!(
        error
            .failures
            .iter()
            .any(|failure| failure.contains(reason)),
        "missing reason {reason}: {:?}",
        error.failures,
    );
    assert!(!error.estimate.meets_target());
}

#[test]
fn valid_conditional_estimate_round_trips() {
    let estimate = estimate();
    assert!(estimate.meets_target(), "{estimate}");
    let json = serde_json::to_string(&estimate).unwrap();
    let restored: PqEstimate = serde_json::from_str(&json).unwrap();
    assert!(restored.check().is_ok());
}

#[test]
fn invalid_targets_are_refused_before_calculation() {
    for bits in [
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        0.0,
        -1.0,
        f64::MAX,
    ] {
        let mut target = PqTarget::QROM_128;
        target.security_bits = bits;
        let estimate =
            PqEstimate::estimate(&params(), BASE_FIELD_ORDER, 10, hash(), workload(), target);
        let reason = if bits == f64::MAX {
            "required_rbr_bits"
        } else {
            "target.security_bits"
        };
        assert_refused(estimate, reason);
    }
}

#[test]
fn invalid_hash_dimensions_are_refused() {
    for bits in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 0.0, -1.0] {
        let mut merkle = hash();
        merkle.merkle_digest_bits = bits;
        assert_refused(
            PqEstimate::estimate(
                &params(),
                BASE_FIELD_ORDER,
                10,
                merkle,
                workload(),
                PqTarget::QROM_128,
            ),
            "merkle_digest_bits",
        );
        let mut transcript = hash();
        transcript.transcript_capacity_bits = bits;
        assert_refused(
            PqEstimate::estimate(
                &params(),
                BASE_FIELD_ORDER,
                10,
                transcript,
                workload(),
                PqTarget::QROM_128,
            ),
            "transcript_capacity_bits",
        );
    }
}

#[test]
fn invalid_field_dimensions_are_refused() {
    for order in [
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        0.0,
        -1.0,
        0.5,
        1.0,
    ] {
        let estimate =
            PqEstimate::estimate(&params(), order, 10, hash(), workload(), PqTarget::QROM_128);
        assert!(estimate
            .failures
            .iter()
            .any(|reason| reason.contains("base_field_order")));
        assert_refused(estimate, "challenge_field_bits");
    }
    assert_refused(
        PqEstimate::estimate(
            &params(),
            BASE_FIELD_ORDER,
            0,
            hash(),
            workload(),
            PqTarget::QROM_128,
        ),
        "extension_degree",
    );
}

#[test]
fn invalid_workloads_are_refused_without_upstream_panics() {
    let mutations: [(&str, fn(&mut PqWorkload)); 10] = [
        ("max_constraints_per_air", |w| w.max_constraints_per_air = 0),
        ("num_airs", |w| w.num_airs = 0),
        ("max_constraint_degree", |w| w.max_constraint_degree = 0),
        ("num_trace_columns", |w| w.num_trace_columns = 0),
        ("num_stacked_columns", |w| w.num_stacked_columns = 0),
        ("num_stacked_columns", |w| w.num_stacked_columns = 1),
        ("num_airs", |w| w.num_airs = usize::MAX),
        ("max_constraint_degree", |w| {
            w.max_constraint_degree = usize::MAX
        }),
        ("max_log_trace_height", |w| {
            w.max_log_trace_height = usize::MAX
        }),
        ("n_logup", |w| w.n_logup = usize::MAX),
    ];
    for (reason, mutate) in mutations {
        let mut workload = workload();
        mutate(&mut workload);
        assert_refused(
            PqEstimate::estimate(
                &params(),
                BASE_FIELD_ORDER,
                10,
                hash(),
                workload,
                PqTarget::QROM_128,
            ),
            reason,
        );
    }
    let mut workload = workload();
    workload.max_constraints_per_air = usize::MAX;
    assert_refused(
        PqEstimate::estimate(
            &params(),
            BASE_FIELD_ORDER,
            10,
            hash(),
            workload,
            PqTarget::QROM_128,
        ),
        "arithmetic bounds",
    );
}

#[test]
fn zero_log_dimensions_and_absent_logup_keep_their_meaning() {
    let mut params = params();
    params.logup.max_interaction_count = 0;
    let mut workload = workload();
    workload.max_log_trace_height = 0;
    workload.n_logup = 0;
    let estimate = PqEstimate::estimate(
        &params,
        BASE_FIELD_ORDER,
        10,
        hash(),
        workload,
        PqTarget::QROM_128,
    );
    assert_eq!(estimate.logup_bits, f64::INFINITY);
    assert!(estimate.check().is_ok());
}

#[test]
fn deserialized_failures_are_not_an_authority() {
    let mut data = serde_json::to_value(estimate()).unwrap();
    data["whir_bits"] = serde_json::json!(0.0);
    data["failures"] = serde_json::json!([]);
    let restored: PqEstimate = serde_json::from_value(data).unwrap();
    assert_refused(restored, "whir");

    let mut data = serde_json::to_value(estimate()).unwrap();
    data["hash"]["merkle_digest_bits"] = serde_json::json!(16.0);
    data["failures"] = serde_json::json!([]);
    let restored: PqEstimate = serde_json::from_value(data).unwrap();
    assert_refused(restored, "merkle");
}

#[test]
fn mutated_numeric_summaries_are_revalidated() {
    let mutations: [(&str, fn(&mut PqEstimate)); 9] = [
        ("required_rbr_bits", |e| e.required_rbr_bits = 1.0),
        ("rbr_bits", |e| e.rbr_bits = f64::INFINITY),
        ("fs_error_log2_at_budget", |e| {
            e.fs_error_log2_at_budget = 0.0
        }),
        ("protocol_security_bits", |e| {
            e.protocol_security_bits = f64::NAN
        }),
        ("merkle_security_bits", |e| e.merkle_security_bits = 1.0),
        ("transcript_security_bits", |e| {
            e.transcript_security_bits = 1.0
        }),
        ("security_bits", |e| e.security_bits = f64::NAN),
        ("challenge_field_bits", |e| {
            e.challenge_field_bits = f64::INFINITY
        }),
        ("gkr", |e| e.gkr_bits = f64::INFINITY),
    ];
    for (reason, mutate) in mutations {
        let mut estimate = estimate();
        mutate(&mut estimate);
        assert_refused(estimate, reason);
    }
    let mut estimate = estimate();
    estimate.zerocheck_bits = f64::NAN;
    assert_refused(estimate, "zerocheck");
}
