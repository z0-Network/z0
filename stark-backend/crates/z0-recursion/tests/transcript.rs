//! The transcript AIR reproduces the native verifier's Fiat-Shamir transcript of a real proof and
//! proves under the PQ engine, with every transcript value looked up by another AIR.

use std::sync::Arc;

use openvm_stark_backend::{
    p3_field::{PrimeCharacteristicRing, PrimeField32},
    p3_matrix::dense::RowMajorMatrix,
    prover::{AirProvingContext, ColMajorMatrix, CpuColMajorBackend, ProvingContext},
    test_utils::{
        dummy_airs::interaction::dummy_interaction_air::{DummyInteractionChip, DummyInteractionData},
        InteractionsFixture11, TestFixture,
    },
    verifier::verify,
    AirRef, StarkEngine, TranscriptHistory,
};
use openvm_stark_sdk::config::pq::{p24_perm, pq_app_params, P24DuplexSpongeRecorder, Pq128InnerConfig, PqRefEngine};
use p3_baby_bear::BabyBear;
use z0_recursion::transcript::{transcript_rows, transcript_split, transcript_trace, TranscriptAir};

type SC = Pq128InnerConfig;
const BUS: u16 = 3;
const CHAIN_BUS: u16 = 30;

struct NativeLog {
    is_sample: Vec<bool>,
    values: Vec<BabyBear>,
    states: Vec<[BabyBear; 24]>,
}

/// The transcript of the native verifier on a real proof (two AIRs with interactions).
fn native_log() -> NativeLog {
    let engine = PqRefEngine::<SC>::new(z0_recursion::inner_params(pq_app_params(12).unwrap()));
    let (vk, proof) = InteractionsFixture11.keygen_and_prove(&engine);
    let mut recorder = P24DuplexSpongeRecorder::from(p24_perm());
    verify(engine.config(), &vk, &proof, &mut recorder).expect("native verification");
    let log = recorder.into_log();
    NativeLog { is_sample: log.samples().to_vec(), values: log.values().to_vec(), states: log.perm_results().clone() }
}

fn log_rows(is_sample: &[bool]) -> usize {
    transcript_rows(is_sample).len().next_power_of_two().trailing_zeros() as usize
}

/// How often each position is looked up: every sample once, observed values 0, 1 or 2 times.
fn lookups(is_sample: &[bool]) -> Vec<u32> {
    is_sample.iter().enumerate().map(|(t, &s)| if s { 1 } else { (t % 3) as u32 }).collect()
}

#[test]
fn transcript_trace_equals_native_sponge() {
    let log = native_log();
    assert!(log.is_sample.iter().any(|&s| s) && log.is_sample.iter().any(|&s| !s));
    let (_, states) = transcript_trace(&log.is_sample, &log.values, log_rows(&log.is_sample));
    // The recorder logs the initial zero state first.
    let native = &log.states[1..];
    assert!(states.len() == native.len() || states.len() == native.len() + 1);
    assert_eq!(&states[..native.len()], native);
    println!(
        "transcript: {} operations ({} samples), {} permutations",
        log.is_sample.len(),
        log.is_sample.iter().filter(|&&s| s).count(),
        native.len()
    );
}

struct TranscriptFixture {
    log: NativeLog,
    /// Position whose looked-up value is changed.
    tamper: Option<usize>,
    /// The table in two parts at this row; with `true` the second part gets the trace rows
    /// one further on, so its first permutation does not continue the first part.
    split: Option<(usize, bool)>,
}

impl TranscriptFixture {
    fn reader(&self) -> DummyInteractionChip<SC> {
        let k = lookups(&self.log.is_sample);
        let n = self.log.values.len().next_power_of_two();
        let mut count = vec![0u32; n];
        let mut fields = vec![vec![0u32, 0u32]; n];
        for (t, v) in self.log.values.iter().enumerate() {
            count[t] = k[t];
            fields[t] = vec![t as u32, v.as_canonical_u32()];
        }
        if let Some(t) = self.tamper {
            assert!(count[t] > 0);
            fields[t][1] = (fields[t][1] + 1) % 2_013_265_921;
        }
        let mut chip = DummyInteractionChip::new_without_partition(2, true, BUS);
        chip.load_data(DummyInteractionData { count, fields });
        chip
    }
}

impl TestFixture<SC> for TranscriptFixture {
    fn airs(&self) -> Vec<AirRef<SC>> {
        let s = &self.log.is_sample;
        let whole = TranscriptAir::new(BUS, s, &lookups(s), log_rows(s));
        match self.split {
            None => vec![Arc::new(whole), self.reader().air()],
            Some((cut, _)) => {
                let (head, tail) = whole.split(CHAIN_BUS, cut, cut);
                vec![Arc::new(head), Arc::new(tail), self.reader().air()]
            }
        }
    }

    fn generate_proving_ctx(&self) -> ProvingContext<CpuColMajorBackend<SC>> {
        let s = &self.log.is_sample;
        let ctx = |t: &RowMajorMatrix<BabyBear>| AirProvingContext::simple(ColMajorMatrix::from_row_major(t), vec![]);
        match self.split {
            None => {
                let (trace, _) = transcript_trace(s, &self.log.values, log_rows(s));
                ProvingContext::new(vec![(0, ctx(&trace)), (1, self.reader().generate_proving_ctx())])
            }
            Some((cut, shifted)) => {
                let (trace, _) = transcript_trace(s, &self.log.values, log_rows(s) + 1);
                let w = trace.width;
                let from = if shifted { cut + 1 } else { cut };
                let head = RowMajorMatrix::new(trace.values[..cut * w].to_vec(), w);
                let tail = RowMajorMatrix::new(trace.values[from * w..(from + cut) * w].to_vec(), w);
                ProvingContext::new(vec![(0, ctx(&head)), (1, ctx(&tail)), (2, self.reader().generate_proving_ctx())])
            }
        }
    }
}

#[test]
fn transcript_air_proves_and_verifies_under_pq_engine() {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(14).unwrap()));
    let fx = TranscriptFixture { log: native_log(), tamper: None, split: None };
    let (vk, proof) = fx.keygen_and_prove(&engine);
    engine.verify(&vk, &proof).expect("transcript AIR proof verifies");
}

#[test]
fn transcript_in_two_parts() {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(14).unwrap()));
    let log = native_log();
    let cut = 1usize << (log_rows(&log.is_sample) - 1);
    let fx = TranscriptFixture { log, tamper: None, split: Some((cut, false)) };
    let (vk, proof) = fx.keygen_and_prove(&engine);
    engine.verify(&vk, &proof).expect("both parts verify");
    let fx = TranscriptFixture { log: native_log(), tamper: None, split: Some((cut, true)) };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (vk, proof) = fx.keygen_and_prove(&engine);
        engine.verify(&vk, &proof).is_ok()
    }));
    assert!(!matches!(result, Ok(true)), "a second part that does not continue the first must not verify");
    assert_eq!(transcript_split(58_765), None);
    assert_eq!(transcript_split(34_552), Some((32_768, 2048)));
}

fn refused(tamper: usize) {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(14).unwrap()));
    let fx = TranscriptFixture { log: native_log(), tamper: Some(tamper), split: None };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (vk, proof) = fx.keygen_and_prove(&engine);
        engine.verify(&vk, &proof).is_ok()
    }));
    assert!(!matches!(result, Ok(true)), "a wrong transcript value must not verify");
}

#[test]
fn wrong_challenge_is_refused() {
    let log = native_log();
    let t = log.is_sample.iter().position(|&s| s).unwrap();
    refused(t);
}

#[test]
fn wrong_observed_value_is_refused() {
    let log = native_log();
    let k = lookups(&log.is_sample);
    let t = (0..k.len()).find(|&t| !log.is_sample[t] && k[t] > 0).unwrap();
    refused(t);
}

#[test]
fn row_shapes_follow_the_duplex_sponge() {
    // observe x3, sample x2, observe x9, sample x9.
    let mut ops = vec![false; 3];
    ops.extend([true; 2]);
    ops.extend([false; 9]);
    ops.extend([true; 9]);
    let rows = transcript_rows(&ops);
    let shape: Vec<(usize, usize)> = rows.iter().map(|r| (r.n_abs, r.n_smp)).collect();
    // 3 observed + permute, 2 samples; 8 observed + permute; 1 observed + permute, 8 samples;
    // permute, 1 sample.
    assert_eq!(shape, vec![(3, 2), (8, 0), (1, 8), (0, 1)]);
    assert_eq!(rows[2].t_abs, 13);
    assert_eq!(rows[2].t_smp, 14);
    assert_eq!(rows[3].t_smp, 22);
    let _ = BabyBear::ZERO;
}
