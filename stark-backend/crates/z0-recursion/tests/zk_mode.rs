//! Review checks of the ZK layer of the inner proof: an inverse of zero has no witness, the mode
//! of the checked proof (ZK layer or plain) comes from the child key, and a build without
//! `zk-inner` refuses a key with the ZK layer.
//!
//!   cargo test --release -p z0-recursion --test zk_mode
//!   cargo test --release -p z0-recursion --features zk-inner --test zk_mode

use std::sync::Arc;

use openvm_stark_backend::{
    p3_field::PrimeCharacteristicRing,
    p3_matrix::dense::RowMajorMatrix,
    prover::{AirProvingContext, ColMajorMatrix, CpuColMajorBackend, ProvingContext},
    test_utils::{InteractionsFixture11, TestFixture},
    verifier::verify,
    AirRef, FiatShamirTranscript, StarkEngine, TranscriptHistory,
};
use openvm_stark_sdk::config::pq::{p24_perm, pq_app_params, P24DuplexSpongeRecorder, Pq128InnerConfig, PqRefEngine};
use p3_baby_bear::BabyBear;
use z0_recursion::{
    batch::BatchShape,
    ef10::D,
    program::{program_trace, Program, ProgramAir, PG_C, PROGRAM_WIDTH},
    transcript::{transcript_rows, transcript_trace, TranscriptAir},
};

type SC = Pq128InnerConfig;
const TRANSCRIPT_BUS: u16 = 3;
const NODE_BUS: u16 = 4;
const OUT_BUS: u16 = 5;

/// A transcript that observes `x` (one extension element) and samples one.
fn transcript(x: [BabyBear; D]) -> (Vec<bool>, Vec<BabyBear>) {
    let mut ts = P24DuplexSpongeRecorder::from(p24_perm());
    for v in x {
        FiatShamirTranscript::<SC>::observe(&mut ts, v);
    }
    for _ in 0..D {
        let _ = FiatShamirTranscript::<SC>::sample(&mut ts);
    }
    let log = ts.into_log();
    (log.samples().to_vec(), log.values().to_vec())
}

/// The circuit `c = x^-1` on the observed `x`, with the program row of `c` replaced by `forged`.
fn inverse_accepted(x: [BabyBear; D], forged: Option<[BabyBear; D]>) -> bool {
    let (is_sample, values) = transcript(x);
    let mut p = Program::new();
    let a = p.ext(0);
    let _ = p.inv(a);
    let mut lookups = vec![0u32; values.len()];
    p.add_lookups(&mut lookups);
    let log_rows = transcript_rows(&is_sample).len().next_power_of_two().trailing_zeros() as usize;
    let airs: Vec<AirRef<SC>> = vec![
        Arc::new(TranscriptAir::new(TRANSCRIPT_BUS, &is_sample, &lookups, log_rows)),
        Arc::new(ProgramAir::new(TRANSCRIPT_BUS, NODE_BUS, OUT_BUS, &p)),
    ];
    let (mut prog, _) = program_trace(&p, &values);
    if let Some(c) = forged {
        let row: &mut [BabyBear] = &mut prog.values[PROGRAM_WIDTH..2 * PROGRAM_WIDTH];
        row[PG_C..PG_C + D].copy_from_slice(&c);
    }
    let traces: [RowMajorMatrix<BabyBear>; 2] = [transcript_trace(&is_sample, &values, log_rows).0, prog];
    let per_air: Vec<(usize, AirProvingContext<CpuColMajorBackend<SC>>)> =
        traces.iter().enumerate().map(|(i, t)| (i, AirProvingContext::simple(ColMajorMatrix::from_row_major(t), vec![]))).collect();
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(14).unwrap()));
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.debug(&airs, &ProvingContext::new(per_air)))).is_ok()
}

#[test]
fn an_inverse_of_zero_has_no_witness() {
    let one = core::array::from_fn(|k| BabyBear::from_bool(k == 0));
    let three_x = core::array::from_fn(|k| BabyBear::from_usize(3 * usize::from(k == 1)));
    assert!(inverse_accepted(one, None), "x = 1");
    assert!(inverse_accepted(three_x, None), "x = 3X");
    let zero = [BabyBear::ZERO; D];
    assert!(!inverse_accepted(zero, None), "x = 0, generated row");
    for k in 0..D {
        let c = core::array::from_fn(|i| BabyBear::from_usize(usize::from(i == k) * (k + 2)));
        assert!(!inverse_accepted(zero, Some(c)), "x = 0, c = {} X^{k}", k + 2);
    }
    // A wrong inverse of a nonzero value is refused too.
    assert!(!inverse_accepted(one, Some(three_x)));
}

/// The toy proof's key, heights and recorded transcript.
fn toy(plain: bool) -> (openvm_stark_backend::keygen::types::MultiStarkVerifyingKey<SC>, Vec<Option<usize>>, Vec<bool>) {
    let mut params = pq_app_params(16).unwrap();
    if plain {
        params = params.with_plain();
    }
    let engine = PqRefEngine::<SC>::new(params);
    let (vk, proof) = InteractionsFixture11.keygen_and_prove(&engine);
    let mut recorder = P24DuplexSpongeRecorder::from(p24_perm());
    verify(engine.config(), &vk, &proof, &mut recorder).expect("native verification");
    let heights = proof.trace_vdata.iter().map(|v| v.as_ref().map(|v| v.log_height)).collect();
    (vk, heights, recorder.into_log().samples().to_vec())
}

/// Without `zk-inner` a key with the ZK layer is refused, not checked as plain: the shapes of
/// the circuit cannot be built for it. Its plain twin is checked plain.
#[cfg(not(feature = "zk-inner"))]
#[test]
fn without_zk_inner_a_zk_key_is_refused() {
    let (vk, heights, _) = toy(false);
    assert!(!vk.inner.params.plain, "the key is not marked plain");
    assert_eq!(z0_recursion::inner_zk(&vk.inner.params), Err(z0_recursion::ZkKeyWithoutZkInner));
    let quiet = |f: &dyn Fn()| {
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).is_err();
        std::panic::set_hook(hook);
        out
    };
    assert!(quiet(&|| drop(BatchShape::new(&vk.inner, &heights))), "batch shape of a ZK key");
    assert!(quiet(&|| drop(z0_recursion::stack::StackLayout::new(&vk.inner.params, 1 << 20, 1))), "stack layout of a ZK key");

    let (plain_vk, plain_heights, _) = toy(true);
    assert_eq!(z0_recursion::inner_zk(&plain_vk.inner.params), Ok(false));
    assert!(BatchShape::new(&plain_vk.inner, &plain_heights).zk.is_none());
    assert!(z0_recursion::stack::StackLayout::new(&plain_vk.inner.params, 1 << 20, 1).zk.is_none());
}

/// With `zk-inner` the child key fixes the mode: the plain twin of a key has another pre-hash and
/// a transcript layout whose challenge positions are not those of a proof of the other mode, so a
/// verifier circuit of one mode cannot absorb the transcript of the other.
#[cfg(feature = "zk-inner")]
#[test]
fn the_child_key_fixes_the_mode() {
    use openvm_stark_backend::keygen::compute_vk_pre_hash;
    use z0_recursion::batch::BatchLayout;
    let (zk_vk, heights, zk_samples) = toy(false);
    let (plain_vk, plain_heights, plain_samples) = toy(true);
    assert_eq!(heights, plain_heights);
    let config = PqRefEngine::<SC>::new(zk_vk.inner.params.clone());
    assert_ne!(compute_vk_pre_hash(config.config(), &zk_vk.inner), compute_vk_pre_hash(config.config(), &plain_vk.inner));
    assert_eq!(zk_vk.pre_hash, compute_vk_pre_hash(config.config(), &zk_vk.inner));
    let (zk_shape, plain_shape) = (BatchShape::new(&zk_vk.inner, &heights), BatchShape::new(&plain_vk.inner, &heights));
    assert!(zk_shape.zk.is_some() && plain_shape.zk.is_none());
    let (zl, pl) = (BatchLayout::new(&zk_shape), BatchLayout::new(&plain_shape));
    assert_eq!(&zk_samples[zl.t_alpha..zl.end], &zl.is_sample()[..]);
    assert_eq!(&plain_samples[pl.t_alpha..pl.end], &pl.is_sample()[..]);
    let fits = |samples: &[bool], l: &BatchLayout| samples.len() >= l.end && samples[l.t_alpha..l.end] == l.is_sample()[..];
    assert!(!fits(&zk_samples, &pl), "a ZK transcript in the plain layout");
    assert!(!fits(&plain_samples, &zl), "a plain transcript in the ZK layout");
    assert_ne!(zk_samples, plain_samples);
}
