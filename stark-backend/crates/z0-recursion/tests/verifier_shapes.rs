//! Batch constraints and the stacked reduction on proofs of different shapes: no interactions
//! (no GKR), public values, preprocessed and cached parts, traces below and above the skip
//! domain, rotations. For each proof the layouts generated from the verifying key match the
//! native transcript, the replays accept, and the two generated programs compute the native
//! final evaluation and final sum. The mixed proof is then proved as one circuit: everything
//! the native verifier does between the preamble and WHIR.

use std::sync::Arc;

use openvm_stark_backend::{
    keygen::types::MultiStarkVerifyingKey,
    p3_field::PrimeCharacteristicRing,
    proof::Proof,
    prover::{AirProvingContext, ColMajorMatrix, CpuColMajorBackend, ProvingContext},
    test_utils::{FibFixture, InteractionsFixture11, MixtureFixture, TestFixture},
    verifier::verify,
    AirRef, StarkEngine, SystemParams, TranscriptHistory,
};
use openvm_stark_sdk::config::pq::{p24_perm, pq_app_params, P24DuplexSpongeRecorder, Pq128InnerConfig, PqRefEngine};
use p3_baby_bear::BabyBear;
use z0_recursion::{
    batch::{batch_claim_trace, batch_sumcheck_trace, batch_witness, BatchClaimAir, BatchLayout, BatchShape, BatchSumcheckAir, BatchWitness},
    batch_final::batch_final_program,
    ef10::{from_coeffs, Ef10, D},
    gkr::{gkr_layer_trace, gkr_sumcheck_trace, GkrLayerAir, GkrSumcheckAir},
    program::{program_trace, Gate, Program, ProgramAir},
    stack::{stack_claim_trace, stack_uni_trace, stack_witness, uni_trace, StackClaimAir, StackLayout, StackUniAir, StackWitness},
    stack_final::{claim_positions, stack_final_program},
    transcript::{transcript_rows, transcript_trace, TranscriptAir},
    whir::{sumcheck_trace, SumcheckRound, WhirLayout, WhirSumcheckAir},
};

type SC = Pq128InnerConfig;
const TRANSCRIPT_BUS: u16 = 3;
const STACK_BUS: u16 = 21;
const STACK_CLAIM_BUS: u16 = 22;
const GKR_CLAIM_BUS: u16 = 23;
const GKR_OUT_BUS: u16 = 24;
const GKR_RESULT_BUS: u16 = 25;
const BATCH_SUM_BUS: u16 = 26;
const BATCH_CLAIM_BUS: u16 = 27;
const BATCH_NODE_BUS: u16 = 28;
const STACK_NODE_BUS: u16 = 29;

struct Native {
    params: SystemParams,
    vk: MultiStarkVerifyingKey<SC>,
    proof: Proof<SC>,
    is_sample: Vec<bool>,
    values: Vec<BabyBear>,
}

/// A plain proof in every build: the circuit here is the plain verifier, without the ZK layer
/// (`src/zk.rs`), and one of its shapes has no interactions, so no ZK-GKR.
fn prove_native(fixture: &dyn Fn(&PqRefEngine<SC>) -> (MultiStarkVerifyingKey<SC>, Proof<SC>)) -> Native {
    let params = pq_app_params(16).unwrap().with_plain();
    let engine = PqRefEngine::<SC>::new(params.clone());
    let (vk, proof) = fixture(&engine);
    let mut recorder = P24DuplexSpongeRecorder::from(p24_perm());
    verify(engine.config(), &vk, &proof, &mut recorder).expect("native verification");
    let log = recorder.into_log();
    Native { params, vk, proof, is_sample: log.samples().to_vec(), values: log.values().to_vec() }
}

/// Everything the circuit needs from one native proof.
struct Verifier {
    native: Native,
    shape: BatchShape,
    bl: BatchLayout,
    sl: StackLayout,
    bw: BatchWitness,
    sw: StackWitness,
    batch_program: Program,
    stack_program: Program,
}

impl Verifier {
    /// Builds the layouts, replays and programs, checking each against the native transcript.
    fn new(native: Native) -> Self {
        let heights: Vec<Option<usize>> = native.proof.trace_vdata.iter().map(|v| v.as_ref().map(|v| v.log_height)).collect();
        let shape = BatchShape::new(&native.vk.inner, &heights);
        let bl = BatchLayout::new(&shape);
        let whir_start = native.values.len() - WhirLayout::new(&native.params).len();
        let total_width: usize = native.proof.stacking_proof.stacking_openings.iter().map(|v| v.len()).sum();
        let sl = StackLayout::new(&native.params, whir_start, total_width);
        // The preamble is observed only; the two layouts cover the transcript up to WHIR.
        assert!(native.is_sample[..bl.t_alpha].iter().all(|s| !s));
        assert_eq!(&native.is_sample[bl.t_alpha..bl.end], &bl.is_sample()[..]);
        assert_eq!(bl.end, sl.t_lambda);

        let bw = batch_witness(&shape, &bl, &native.values).expect("batch replay");
        let batch_program = batch_final_program(&native.vk.inner, &shape, &bl);
        assert_eq!(batch_program.eval(&native.values)[batch_program.outputs[0].node], bw.last_claim, "native final evaluation");

        let ext = |t: usize| -> Ef10 { from_coeffs(&core::array::from_fn(|k| native.values[t + k])) };
        let claims: Vec<(Ef10, Ef10)> = claim_positions(&shape, &bl).into_iter().map(|t| (ext(t), ext(t + D))).collect();
        let sw = stack_witness(&sl, &claims, &native.values).expect("stack replay");
        let stack_program = stack_final_program(&shape, &bl, &sl);
        assert_eq!(stack_program.eval(&native.values)[stack_program.outputs[0].node], sw.last_claim, "native final sum");
        Self { native, shape, bl, sl, bw, sw, batch_program, stack_program }
    }

    fn describe(&self, name: &str) {
        let products = |p: &Program| p.gates.iter().filter(|g| matches!(g, Gate::MulAdd(..))).count();
        println!(
            "{name}: traces n = {:?}, parts {:?}, gkr layers {}, batch rounds {}, {} column openings, {} stacked columns; programs: batch {} gates ({} products), stack {} gates ({} products); transcript {} elements",
            self.shape.traces.iter().map(|t| t.n).collect::<Vec<_>>(),
            self.shape.traces.iter().map(|t| t.parts.clone()).collect::<Vec<_>>(),
            self.bl.gkr.as_ref().map_or(0, |g| g.layers.len()),
            self.bl.rounds.len(),
            self.sw.t_claims.len(),
            (self.native.values.len() - WhirLayout::new(&self.native.params).len() - self.sl.t_openings) / D,
            self.batch_program.gates.len(),
            products(&self.batch_program),
            self.stack_program.gates.len(),
            products(&self.stack_program),
            self.native.values.len()
        );
    }
}

fn interactions() -> Verifier {
    Verifier::new(prove_native(&|e| InteractionsFixture11.keygen_and_prove(e)))
}

/// One AIR with public values and no interactions: no GKR.
fn fibonacci() -> Verifier {
    Verifier::new(prove_native(&|e| FibFixture::new(0, 1, 1 << 7).keygen_and_prove(e)))
}

/// Fibonacci with public values, interactions, a cached part, a preprocessed trace and wide
/// self-interacting traces of height 2^8.
fn mixture() -> Verifier {
    Verifier::new(prove_native(&|e| MixtureFixture::standard(8, e.config().clone()).keygen_and_prove(e)))
}

#[test]
fn programs_equal_the_native_checks_on_every_shape() {
    let v = interactions();
    v.describe("interactions");
    let v = fibonacci();
    assert!(v.bl.gkr.is_none());
    v.describe("fibonacci");
    let v = mixture();
    assert!(v.shape.traces.iter().any(|t| t.has_preprocessed));
    assert!(v.shape.traces.iter().any(|t| t.parts.len() > 1 + usize::from(t.has_preprocessed)));
    assert!(v.shape.traces.iter().any(|t| !t.t_public_values.is_empty()));
    assert!(!v.bl.rounds.is_empty());
    v.describe("mixture");
}

#[derive(Clone, Copy, PartialEq)]
enum Tamper {
    None,
    /// The batch program runs on a column opening that is not the one in the transcript.
    ColumnOpening,
    /// The stack program runs on a stacking opening that is not the one in the transcript.
    StackingOpening,
    /// A batch sumcheck message in the trace that is not the one in the transcript.
    RoundPoly,
}

struct VerifierFixture {
    v: Verifier,
    tamper: Tamper,
}

impl VerifierFixture {
    fn lookups(&self) -> Vec<u32> {
        let v = &self.v;
        let mut k = vec![0u32; v.native.values.len()];
        v.bl.add_lookups(&mut k);
        v.batch_program.add_lookups(&mut k);
        for t in v.sl.t_lambda..v.sl.t_openings {
            k[t] += 1;
        }
        for t in claim_positions(&v.shape, &v.bl) {
            k[t..t + 2 * D].iter_mut().for_each(|x| *x += 1);
        }
        v.stack_program.add_lookups(&mut k);
        k
    }

    fn transcript_log_rows(&self) -> usize {
        transcript_rows(&self.v.native.is_sample).len().next_power_of_two().trailing_zeros() as usize
    }

    fn has_gkr(&self) -> bool {
        self.v.bl.gkr.is_some()
    }
}

impl TestFixture<SC> for VerifierFixture {
    fn airs(&self) -> Vec<AirRef<SC>> {
        let v = &self.v;
        let (bl, sl) = (&v.bl, &v.sl);
        let mut airs: Vec<AirRef<SC>> =
            vec![Arc::new(TranscriptAir::new(TRANSCRIPT_BUS, &v.native.is_sample, &self.lookups(), self.transcript_log_rows()))];
        if let Some(gkr) = &bl.gkr {
            airs.push(Arc::new(GkrSumcheckAir::new(TRANSCRIPT_BUS, GKR_CLAIM_BUS, GKR_OUT_BUS, gkr)));
            airs.push(Arc::new(GkrLayerAir::new(TRANSCRIPT_BUS, GKR_CLAIM_BUS, GKR_OUT_BUS, GKR_RESULT_BUS, gkr)));
        }
        airs.push(Arc::new(BatchClaimAir::new(TRANSCRIPT_BUS, GKR_RESULT_BUS, BATCH_SUM_BUS, bl)));
        airs.push(Arc::new(StackUniAir::with_positions(TRANSCRIPT_BUS, BATCH_SUM_BUS, BATCH_CLAIM_BUS, bl.t_coeffs, bl.n_uni, bl.t_r0, v.shape.l_skip)));
        airs.push(Arc::new(BatchSumcheckAir::new(TRANSCRIPT_BUS, BATCH_CLAIM_BUS, bl)));
        airs.push(Arc::new(ProgramAir::new(TRANSCRIPT_BUS, BATCH_NODE_BUS, BATCH_CLAIM_BUS, &v.batch_program)));
        airs.push(Arc::new(StackClaimAir::from_transcript(TRANSCRIPT_BUS, STACK_BUS, sl, &claim_positions(&v.shape, bl))));
        airs.push(Arc::new(StackUniAir::new(TRANSCRIPT_BUS, STACK_BUS, STACK_CLAIM_BUS, sl)));
        airs.push(Arc::new(WhirSumcheckAir::from_groups(TRANSCRIPT_BUS, STACK_CLAIM_BUS, &[sl.rounds.clone()])));
        airs.push(Arc::new(ProgramAir::new(TRANSCRIPT_BUS, STACK_NODE_BUS, STACK_CLAIM_BUS, &v.stack_program)));
        airs
    }

    fn generate_proving_ctx(&self) -> ProvingContext<CpuColMajorBackend<SC>> {
        let v = &self.v;
        let mut bw = v.bw.clone();
        if self.tamper == Tamper::RoundPoly {
            bw.rounds[0].1[2] += Ef10::ONE;
        }
        let mut batch_values = v.native.values.clone();
        if self.tamper == Tamper::ColumnOpening {
            batch_values[*claim_positions(&v.shape, &v.bl).last().unwrap() + 2] += BabyBear::ONE;
        }
        let mut stack_values = v.native.values.clone();
        if self.tamper == Tamper::StackingOpening {
            stack_values[v.sl.t_openings + D + 4] += BabyBear::ONE;
        }
        let rounds: Vec<SumcheckRound> =
            v.sw.rounds.iter().zip(&v.sw.u[1..]).map(|(&(claim, ev1, ev2), &alpha)| SumcheckRound { claim, ev1, ev2, alpha }).collect();
        let mut traces = vec![transcript_trace(&v.native.is_sample, &v.native.values, self.transcript_log_rows()).0];
        if let Some(gkr) = &bw.gkr {
            traces.push(gkr_sumcheck_trace(gkr));
            traces.push(gkr_layer_trace(gkr));
        }
        traces.push(batch_claim_trace(&bw));
        traces.push(uni_trace(&bw.uni_coeffs, bw.r[0], v.shape.l_skip).0);
        traces.push(batch_sumcheck_trace(&v.bl, &bw));
        traces.push(program_trace(&v.batch_program, &batch_values).0);
        traces.push(stack_claim_trace(&v.sw).0);
        traces.push(stack_uni_trace(&v.sl, &v.sw).0);
        traces.push(sumcheck_trace(&rounds).0);
        traces.push(program_trace(&v.stack_program, &stack_values).0);
        if self.tamper == Tamper::None {
            let cells: usize = traces.iter().map(|t| t.values.len()).sum();
            println!("verifier circuit between the preamble and WHIR: {} AIRs, {cells} main cells", traces.len());
        }
        let per_air: Vec<(usize, AirProvingContext<CpuColMajorBackend<SC>>)> = traces
            .iter()
            .enumerate()
            .map(|(i, t)| (i, AirProvingContext::simple(ColMajorMatrix::from_row_major(t), vec![])))
            .collect();
        ProvingContext::new(per_air)
    }
}

fn accepted(v: Verifier, tamper: Tamper) -> bool {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(16).unwrap()));
    let fx = VerifierFixture { v, tamper };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (vk, proof) = fx.keygen_and_prove(&engine);
        engine.verify(&vk, &proof).is_ok()
    }));
    matches!(result, Ok(true))
}

#[test]
fn mixed_proof_verifies_in_the_circuit() {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(16).unwrap()));
    let fx = VerifierFixture { v: mixture(), tamper: Tamper::None };
    assert!(fx.has_gkr());
    let (vk, proof) = fx.keygen_and_prove(&engine);
    engine.verify(&vk, &proof).expect("batch constraints and the stacked reduction verify");
}

/// Without interactions there is no GKR: the per-trace terms are constrained to sum to zero.
#[test]
fn proof_without_interactions_verifies_in_the_circuit() {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(16).unwrap()));
    let fx = VerifierFixture { v: fibonacci(), tamper: Tamper::None };
    assert!(!fx.has_gkr());
    let (vk, proof) = fx.keygen_and_prove(&engine);
    engine.verify(&vk, &proof).expect("batch constraints and the stacked reduction verify");
}

#[test]
fn wrong_openings_and_messages_are_refused() {
    assert!(!accepted(mixture(), Tamper::ColumnOpening));
    assert!(!accepted(mixture(), Tamper::StackingOpening));
    assert!(!accepted(mixture(), Tamper::RoundPoly));
}
