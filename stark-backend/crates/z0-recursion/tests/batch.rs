//! Batch constraints: the layout from the verifying key matches the native transcript from the
//! first challenge to the stacked reduction, the replay accepts what the native verifier
//! accepted, the program generated from the key computes the native final evaluation, and GKR,
//! the per-trace terms, the univariate round, the sumcheck rounds and the final evaluation prove
//! as one circuit with no stated inputs: everything comes from the transcript.

use std::sync::{Arc, OnceLock};

use openvm_stark_backend::{
    keygen::types::MultiStarkVerifyingKey,
    p3_field::{Field, PrimeCharacteristicRing},
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    proof::{column_openings_by_rot, Proof},
    prover::{AirProvingContext, ColMajorMatrix, CpuColMajorBackend, ProvingContext},
    test_utils::{InteractionsFixture11, TestFixture},
    verifier::verify,
    AirRef, StarkEngine, SystemParams, TranscriptHistory,
};
use openvm_stark_sdk::config::pq::{p24_perm, pq_app_params, P24DuplexSpongeRecorder, Pq128InnerConfig, PqRefEngine};
use p3_baby_bear::BabyBear;
use rand::{rngs::StdRng, Rng, SeedableRng};
use z0_recursion::{
    batch::{
        batch_claim_trace, batch_sumcheck_trace, batch_witness, round_poly_at, BatchClaimAir, BatchLayout, BatchShape, BatchSumcheckAir,
        BatchWitness,
    },
    batch_final::batch_final_program,
    ef10::{from_coeffs, Ef10},
    program::{program_trace, Gate, Program, ProgramAir, PG_C, PROGRAM_WIDTH},
    gkr::{gkr_layer_trace, gkr_sumcheck_trace, GkrLayerAir, GkrSumcheckAir},
    stack::{uni_trace, StackLayout, StackUniAir},
    transcript::{transcript_rows, transcript_trace, TranscriptAir},
    whir::WhirLayout,
};

type SC = Pq128InnerConfig;
const TRANSCRIPT_BUS: u16 = 3;
const GKR_CLAIM_BUS: u16 = 23;
const GKR_OUT_BUS: u16 = 24;
const GKR_RESULT_BUS: u16 = 25;
const BATCH_SUM_BUS: u16 = 26;
const BATCH_CLAIM_BUS: u16 = 27;
const NODE_BUS: u16 = 28;

struct Native {
    params: SystemParams,
    vk: MultiStarkVerifyingKey<SC>,
    proof: Proof<SC>,
    is_sample: Vec<bool>,
    values: Vec<BabyBear>,
}

fn prove_native(params: SystemParams) -> Native {
    let engine = PqRefEngine::<SC>::new(params.clone());
    let (vk, proof) = InteractionsFixture11.keygen_and_prove(&engine);
    let mut recorder = P24DuplexSpongeRecorder::from(p24_perm());
    verify(engine.config(), &vk, &proof, &mut recorder).expect("native verification");
    let log = recorder.into_log();
    Native { params, vk, proof, is_sample: log.samples().to_vec(), values: log.values().to_vec() }
}

/// The fixture proof as this build checks inner proofs.
fn native() -> &'static Native {
    static NATIVE: OnceLock<Native> = OnceLock::new();
    NATIVE.get_or_init(|| prove_native(z0_recursion::inner_params(pq_app_params(16).unwrap())))
}

/// The fixture proof without the ZK layer: the circuit below proves plain GKR, which ZK-GKR
/// replaces for inner proofs with the layer (`src/zk.rs`).
fn plain_native() -> &'static Native {
    static NATIVE: OnceLock<Native> = OnceLock::new();
    NATIVE.get_or_init(|| prove_native(pq_app_params(16).unwrap().with_plain()))
}

fn shape(native: &Native) -> BatchShape {
    let heights: Vec<Option<usize>> = native.proof.trace_vdata.iter().map(|v| v.as_ref().map(|v| v.log_height)).collect();
    BatchShape::new(&native.vk.inner, &heights)
}

#[test]
fn newton_form_equals_lagrange_interpolation() {
    let mut rng = StdRng::seed_from_u64(3);
    let mut random = || from_coeffs(&core::array::from_fn(|_| BabyBear::from_u32(rng.random_range(0..2_013_265_921))));
    for d in 2..=6usize {
        let claim = random();
        let s: Vec<Ef10> = (0..d).map(|_| random()).collect();
        let r = random();
        let mut evals = vec![claim - s[0]];
        evals.extend(&s);
        let mut expected = Ef10::ZERO;
        for i in 0..=d {
            let mut term = evals[i];
            for j in (0..=d).filter(|&j| j != i) {
                let (xi, xj) = (BabyBear::from_usize(i), BabyBear::from_usize(j));
                term = term * (r - xj) * (xi - xj).inverse();
            }
            expected += term;
        }
        assert_eq!(round_poly_at(claim, &s, r), expected, "degree {d}");
    }
}

#[test]
fn layout_and_replay_match_the_native_verifier() {
    let native = native();
    let shape = shape(native);
    let layout = BatchLayout::new(&shape);
    // The layout covers the transcript exactly up to the stacked reduction.
    let whir_start = native.values.len() - WhirLayout::new(&native.params).len();
    let total_width: usize = native.proof.stacking_proof.stacking_openings.iter().map(|v| v.len()).sum();
    let stack = StackLayout::new(&native.params, whir_start, total_width);
    assert_eq!(layout.end, stack.t_lambda);
    assert!(native.is_sample[..layout.t_alpha].iter().all(|s| !s));
    assert_eq!(&native.is_sample[layout.t_alpha..layout.end], &layout.is_sample()[..]);

    let w = batch_witness(&shape, &layout, &native.values).expect("the replay accepts what the native verifier accepted");
    let bp = &native.proof.batch_constraint_proof;
    let terms: Vec<(Ef10, Ef10)> = bp.numerator_term_per_air.iter().copied().zip(bp.denominator_term_per_air.iter().copied()).collect();
    assert_eq!(w.terms, terms);
    assert_eq!(w.uni_coeffs, bp.univariate_round_coeffs);
    for ((_, s), polys) in w.rounds.iter().zip(&bp.sumcheck_round_polys) {
        assert_eq!(s, polys);
    }
    for ((trace, parts), opened) in shape.traces.iter().zip(&bp.column_openings).zip(&w.openings) {
        for (part, cols) in parts.iter().zip(opened) {
            assert_eq!(column_openings_by_rot(part, trace.need_rot).collect::<Vec<_>>(), *cols);
        }
    }
    println!(
        "batch constraints: {} traces (n = {:?}), n_logup {}, {} xi, {} univariate coefficients, {} rounds of degree {}, {} column openings",
        shape.traces.len(),
        shape.traces.iter().map(|t| t.n).collect::<Vec<_>>(),
        shape.n_logup(),
        layout.t_xi.len(),
        layout.n_uni,
        layout.rounds.len(),
        layout.s_deg,
        w.openings.iter().flatten().map(|c| c.len()).sum::<usize>()
    );
    // A changed term or coefficient is refused by the replay as by the native verifier.
    for t in [layout.t_terms[0], layout.t_terms[1] + 13, layout.t_coeffs] {
        let mut values = native.values.clone();
        values[t] += BabyBear::ONE;
        assert!(batch_witness(&shape, &layout, &values).is_none(), "position {t}");
    }
}

/// The native final check `cur_sum == evaluated_claim`: the program generated from the verifying
/// key computes, on the transcript, the claim the sumcheck replay ends with.
#[test]
fn program_computes_the_native_final_evaluation() {
    let native = native();
    let shape = shape(native);
    let layout = BatchLayout::new(&shape);
    let w = batch_witness(&shape, &layout, &native.values).unwrap();
    let program = batch_final_program(&native.vk.inner, &shape, &layout);
    let values = program.eval(&native.values);
    assert_eq!(program.outputs.len(), 1);
    assert_eq!(values[program.outputs[0].node], w.last_claim);
    let count = |f: fn(&Gate) -> bool| program.gates.iter().filter(|g| f(g)).count();
    println!(
        "final evaluation program: {} gates ({} products, {} transcript inputs, {} constants)",
        program.gates.len(),
        count(|g| matches!(g, Gate::MulAdd(..))),
        count(|g| matches!(g, Gate::Ext(_) | Gate::Base(_))),
        count(|g| matches!(g, Gate::Const(_)))
    );
    // Another opening gives another evaluation.
    let mut values = native.values.clone();
    values[layout.t_openings[0][0][0] + 3] += BabyBear::ONE;
    assert_ne!(program.eval(&values)[program.outputs[0].node], w.last_claim);
}

#[derive(Clone, Copy, PartialEq)]
enum Tamper {
    None,
    /// The program runs on a column opening that is not the one in the transcript.
    Opening,
    /// One product in the trace of the program is wrong.
    Gate,
    /// A per-trace term in the trace that is not the transcript's.
    Term,
}

struct BatchFixture {
    native: &'static Native,
    shape: BatchShape,
    layout: BatchLayout,
    w: BatchWitness,
    program: Program,
    tamper: Tamper,
}

impl BatchFixture {
    fn new(tamper: Tamper) -> Self {
        let native = plain_native();
        let shape = shape(native);
        let layout = BatchLayout::new(&shape);
        let mut w = batch_witness(&shape, &layout, &native.values).unwrap();
        if tamper == Tamper::Term {
            w.terms[0].1 += Ef10::ONE;
        }
        let program = batch_final_program(&native.vk.inner, &shape, &layout);
        Self { native, shape, layout, w, program, tamper }
    }

    fn lookups(&self) -> Vec<u32> {
        let mut k = vec![0u32; self.native.values.len()];
        self.layout.add_lookups(&mut k);
        self.program.add_lookups(&mut k);
        k
    }

    fn transcript_log_rows(&self) -> usize {
        transcript_rows(&self.native.is_sample).len().next_power_of_two().trailing_zeros() as usize
    }

    fn program_trace(&self) -> RowMajorMatrix<BabyBear> {
        let mut values = self.native.values.clone();
        if self.tamper == Tamper::Opening {
            values[self.layout.t_openings[1][0][0] + 2] += BabyBear::ONE;
        }
        let (mut trace, _) = program_trace(&self.program, &values);
        if self.tamper == Tamper::Gate {
            let from = self.program.gates.len() / 2;
            let row = (from..).find(|&r| matches!(self.program.gates[r], Gate::MulAdd(..))).unwrap();
            trace.values[row * PROGRAM_WIDTH + PG_C] += BabyBear::ONE;
        }
        trace
    }
}

impl TestFixture<SC> for BatchFixture {
    fn airs(&self) -> Vec<AirRef<SC>> {
        let l = &self.layout;
        let gkr = l.gkr.as_ref().expect("the fixture has interactions");
        vec![
            Arc::new(TranscriptAir::new(TRANSCRIPT_BUS, &self.native.is_sample, &self.lookups(), self.transcript_log_rows())),
            Arc::new(GkrSumcheckAir::new(TRANSCRIPT_BUS, GKR_CLAIM_BUS, GKR_OUT_BUS, gkr)),
            Arc::new(GkrLayerAir::new(TRANSCRIPT_BUS, GKR_CLAIM_BUS, GKR_OUT_BUS, GKR_RESULT_BUS, gkr)),
            Arc::new(BatchClaimAir::new(TRANSCRIPT_BUS, GKR_RESULT_BUS, BATCH_SUM_BUS, l)),
            Arc::new(StackUniAir::with_positions(TRANSCRIPT_BUS, BATCH_SUM_BUS, BATCH_CLAIM_BUS, l.t_coeffs, l.n_uni, l.t_r0, self.shape.l_skip)),
            Arc::new(BatchSumcheckAir::new(TRANSCRIPT_BUS, BATCH_CLAIM_BUS, l)),
            Arc::new(ProgramAir::new(TRANSCRIPT_BUS, NODE_BUS, BATCH_CLAIM_BUS, &self.program)),
        ]
    }

    fn generate_proving_ctx(&self) -> ProvingContext<CpuColMajorBackend<SC>> {
        let gkr = self.w.gkr.as_ref().unwrap();
        let (uni, _, at_r0) = uni_trace(&self.w.uni_coeffs, self.w.r[0], self.shape.l_skip);
        assert_eq!(at_r0, self.w.first_claim);
        let traces = [
            transcript_trace(&self.native.is_sample, &self.native.values, self.transcript_log_rows()).0,
            gkr_sumcheck_trace(gkr),
            gkr_layer_trace(gkr),
            batch_claim_trace(&self.w),
            uni,
            batch_sumcheck_trace(&self.layout, &self.w),
            self.program_trace(),
        ];
        let cells: usize = traces.iter().map(|t| t.values.len()).sum();
        if self.tamper == Tamper::None {
            println!("batch-constraint circuit: 7 AIRs, {cells} main cells, program rows {}", traces[6].height());
        }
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
    let fx = BatchFixture::new(tamper);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (vk, proof) = fx.keygen_and_prove(&engine);
        engine.verify(&vk, &proof).is_ok()
    }));
    matches!(result, Ok(true))
}

#[test]
fn batch_constraints_prove_and_verify() {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(14).unwrap()));
    let fx = BatchFixture::new(Tamper::None);
    let (vk, proof) = fx.keygen_and_prove(&engine);
    engine.verify(&vk, &proof).expect("the batch-constraint circuit verifies");
}

#[test]
fn wrong_term_opening_or_gate_is_refused() {
    assert!(!accepted(Tamper::Term));
    assert!(!accepted(Tamper::Opening));
    assert!(!accepted(Tamper::Gate));
}
