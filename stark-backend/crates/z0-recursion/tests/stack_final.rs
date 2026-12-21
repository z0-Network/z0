//! The whole stacked reduction: the program generated from the shape computes the native final
//! sum, and the claims, the univariate round, the sumcheck rounds and the final sum prove as one
//! circuit with no stated inputs (the column openings are read from the transcript).

use std::sync::{Arc, OnceLock};

use openvm_stark_backend::{
    keygen::types::MultiStarkVerifyingKey,
    p3_field::PrimeCharacteristicRing,
    p3_matrix::dense::RowMajorMatrix,
    proof::Proof,
    prover::{AirProvingContext, ColMajorMatrix, CpuColMajorBackend, ProvingContext},
    test_utils::{InteractionsFixture11, TestFixture},
    verifier::verify,
    AirRef, StarkEngine, SystemParams, TranscriptHistory,
};
use openvm_stark_sdk::config::pq::{p24_perm, pq_app_params, P24DuplexSpongeRecorder, Pq128InnerConfig, PqRefEngine};
use p3_baby_bear::BabyBear;
use z0_recursion::{
    batch::{BatchLayout, BatchShape},
    ef10::{from_coeffs, Ef10, D},
    program::{program_trace, Gate, Program, ProgramAir},
    stack::{stack_claim_trace, stack_uni_trace, stack_witness, StackClaimAir, StackLayout, StackUniAir, StackWitness},
    stack_final::{claim_positions, stack_final_program},
    transcript::{transcript_rows, transcript_trace, TranscriptAir},
    whir::{sumcheck_trace, SumcheckRound, WhirLayout, WhirSumcheckAir},
};

type SC = Pq128InnerConfig;
const TRANSCRIPT_BUS: u16 = 3;
const STACK_BUS: u16 = 21;
const STACK_CLAIM_BUS: u16 = 22;
const NODE_BUS: u16 = 29;

struct Native {
    params: SystemParams,
    vk: MultiStarkVerifyingKey<SC>,
    proof: Proof<SC>,
    is_sample: Vec<bool>,
    values: Vec<BabyBear>,
}

/// A plain proof in every build: the claim chain here has no mask or `R` columns, which the ZK
/// layer adds (`src/zk.rs`).
fn native() -> &'static Native {
    static NATIVE: OnceLock<Native> = OnceLock::new();
    NATIVE.get_or_init(|| {
        let params = pq_app_params(16).unwrap().with_plain();
        let engine = PqRefEngine::<SC>::new(params.clone());
        let (vk, proof) = InteractionsFixture11.keygen_and_prove(&engine);
        let mut recorder = P24DuplexSpongeRecorder::from(p24_perm());
        verify(engine.config(), &vk, &proof, &mut recorder).expect("native verification");
        let log = recorder.into_log();
        Native { params, vk, proof, is_sample: log.samples().to_vec(), values: log.values().to_vec() }
    })
}
struct Setup {
    native: &'static Native,
    shape: BatchShape,
    bl: BatchLayout,
    sl: StackLayout,
    w: StackWitness,
    program: Program,
}

fn setup() -> Setup {
    let native = native();
    let heights: Vec<Option<usize>> = native.proof.trace_vdata.iter().map(|v| v.as_ref().map(|v| v.log_height)).collect();
    let shape = BatchShape::new(&native.vk.inner, &heights);
    let bl = BatchLayout::new(&shape);
    let whir_start = native.values.len() - WhirLayout::new(&native.params).len();
    let total_width: usize = native.proof.stacking_proof.stacking_openings.iter().map(|v| v.len()).sum();
    let sl = StackLayout::new(&native.params, whir_start, total_width);
    assert_eq!(bl.end, sl.t_lambda);
    let ext = |t: usize| -> Ef10 { from_coeffs(&core::array::from_fn(|k| native.values[t + k])) };
    let claims: Vec<(Ef10, Ef10)> = claim_positions(&shape, &bl).into_iter().map(|t| (ext(t), ext(t + D))).collect();
    let w = stack_witness(&sl, &claims, &native.values).expect("the replay accepts the native univariate round");
    let program = stack_final_program(&shape, &bl, &sl);
    Setup { native, shape, bl, sl, w, program }
}

/// The native final check `claim == final_sum`.
#[test]
fn program_computes_the_native_final_sum() {
    let s = setup();
    let values = s.program.eval(&s.native.values);
    assert_eq!(s.program.outputs.len(), 1);
    assert_eq!(values[s.program.outputs[0].node], s.w.last_claim);
    println!(
        "stacked reduction final sum: {} claims, program of {} gates ({} products)",
        s.w.t_claims.len(),
        s.program.gates.len(),
        s.program.gates.iter().filter(|g| matches!(g, Gate::MulAdd(..))).count()
    );
    // Another stacking opening gives another sum.
    let mut changed = s.native.values.clone();
    changed[s.sl.t_openings + 1] += BabyBear::ONE;
    assert_ne!(s.program.eval(&changed)[s.program.outputs[0].node], s.w.last_claim);
}

#[derive(Clone, Copy, PartialEq)]
enum Tamper {
    None,
    /// The program runs on a stacking opening that is not the one in the transcript.
    StackingOpening,
    /// The claim chain uses a column opening that is not the one in the transcript.
    ColumnOpening,
}

struct StackFixture {
    s: Setup,
    tamper: Tamper,
}

impl StackFixture {
    fn new(tamper: Tamper) -> Self {
        let mut s = setup();
        if tamper == Tamper::ColumnOpening {
            s.w.t_claims[1].0 += Ef10::ONE;
        }
        Self { s, tamper }
    }

    fn lookups(&self) -> Vec<u32> {
        let s = &self.s;
        let mut k = vec![0u32; s.native.values.len()];
        // lambda, the coefficients, u_0 and the rounds once each (claim, univariate, sumcheck AIRs).
        for t in s.sl.t_lambda..s.sl.t_openings {
            k[t] += 1;
        }
        for t in claim_positions(&s.shape, &s.bl) {
            k[t..t + 2 * D].iter_mut().for_each(|x| *x += 1);
        }
        s.program.add_lookups(&mut k);
        k
    }

    fn transcript_log_rows(&self) -> usize {
        transcript_rows(&self.s.native.is_sample).len().next_power_of_two().trailing_zeros() as usize
    }

    fn program_trace(&self) -> RowMajorMatrix<BabyBear> {
        let mut values = self.s.native.values.clone();
        if self.tamper == Tamper::StackingOpening {
            values[self.s.sl.t_openings + 4] += BabyBear::ONE;
        }
        program_trace(&self.s.program, &values).0
    }
}

impl TestFixture<SC> for StackFixture {
    fn airs(&self) -> Vec<AirRef<SC>> {
        let s = &self.s;
        vec![
            Arc::new(TranscriptAir::new(TRANSCRIPT_BUS, &s.native.is_sample, &self.lookups(), self.transcript_log_rows())),
            Arc::new(StackClaimAir::from_transcript(TRANSCRIPT_BUS, STACK_BUS, &s.sl, &claim_positions(&s.shape, &s.bl))),
            Arc::new(StackUniAir::new(TRANSCRIPT_BUS, STACK_BUS, STACK_CLAIM_BUS, &s.sl)),
            Arc::new(WhirSumcheckAir::from_groups(TRANSCRIPT_BUS, STACK_CLAIM_BUS, &[s.sl.rounds.clone()])),
            Arc::new(ProgramAir::new(TRANSCRIPT_BUS, NODE_BUS, STACK_CLAIM_BUS, &s.program)),
        ]
    }

    fn generate_proving_ctx(&self) -> ProvingContext<CpuColMajorBackend<SC>> {
        let s = &self.s;
        let rounds: Vec<SumcheckRound> = s
            .w
            .rounds
            .iter()
            .zip(&s.w.u[1..])
            .map(|(&(claim, ev1, ev2), &alpha)| SumcheckRound { claim, ev1, ev2, alpha })
            .collect();
        let traces = [
            transcript_trace(&s.native.is_sample, &s.native.values, self.transcript_log_rows()).0,
            stack_claim_trace(&s.w).0,
            stack_uni_trace(&s.sl, &s.w).0,
            sumcheck_trace(&rounds).0,
            self.program_trace(),
        ];
        let per_air: Vec<(usize, AirProvingContext<CpuColMajorBackend<SC>>)> = traces
            .iter()
            .enumerate()
            .map(|(i, t)| (i, AirProvingContext::simple(ColMajorMatrix::from_row_major(t), vec![])))
            .collect();
        ProvingContext::new(per_air)
    }
}

fn accepted(tamper: Tamper) -> bool {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(14).unwrap()));
    let fx = StackFixture::new(tamper);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (vk, proof) = fx.keygen_and_prove(&engine);
        engine.verify(&vk, &proof).is_ok()
    }));
    matches!(result, Ok(true))
}

#[test]
fn stacked_reduction_proves_and_verifies() {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(14).unwrap()));
    let fx = StackFixture::new(Tamper::None);
    let (vk, proof) = fx.keygen_and_prove(&engine);
    engine.verify(&vk, &proof).expect("the stacked reduction verifies");
}

#[test]
fn wrong_opening_is_refused() {
    assert!(!accepted(Tamper::StackingOpening));
    assert!(!accepted(Tamper::ColumnOpening));
}
