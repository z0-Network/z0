//! The WHIR verifier's algebra as one circuit: transcript, initial claim and batching, sumcheck
//! rounds, query indices, folding, query batching and the final check, connected by their buses,
//! on the native transcript of a real proof. The hashing side (leaf hashes, Merkle paths, the
//! binding of query indices and commitments) is not part of it yet: the opened cells, the opened
//! values of the later rounds and the index lookups are stated by test AIRs.

use std::sync::{Arc, OnceLock};

use openvm_stark_backend::{
    codec::Encode,
    p3_field::PrimeField32,
    p3_matrix::dense::RowMajorMatrix,
    proof::Proof,
    prover::{AirProvingContext, ColMajorMatrix, CpuColMajorBackend, MatrixDimensions, ProvingContext},
    test_utils::{
        dummy_airs::interaction::dummy_interaction_air::{DummyInteractionChip, DummyInteractionData},
        InteractionsFixture11, TestFixture,
    },
    verifier::verify,
    AirRef, StarkEngine, SystemParams, TranscriptHistory,
};
use openvm_stark_sdk::config::pq::{
    p24_perm, pq_app_params, pq_app_params_compact, pq_root_params_johnson_m2_d52, pq_root_params_with_blowup,
    P24DuplexSpongeRecorder, Pq128InnerConfig, Pq128RootConfig, Pq128RootD52Config, PqConfig, PqRefEngine,
    PQ_JOHNSON_M2_D52,
};
use p3_baby_bear::BabyBear;
use z0_recursion::{
    ef10::{coeffs, Ef10, D},
    transcript::{transcript_rows, transcript_trace, TranscriptAir},
    whir::{
        batch_trace, fold_trace, initial_batch_trace, initial_claim_trace, query_trace, sumcheck_trace, whir_witness,
        SumcheckRound, WhirBatchAir, WhirFoldAir, WhirInitialBatchAir, WhirInitialClaimAir, WhirLayout, WhirQueryAir,
        WhirSumcheckAir, WhirWitness,
    },
    whir_final::{
        final_coeff_trace, final_horner_trace, final_mle_trace, final_point_trace, final_witness, FinalCoeffAir,
        FinalHornerAir, FinalLayout, FinalMleAir, FinalPointAir, FinalWitness,
    },
};

type SC = Pq128InnerConfig;
const TRANSCRIPT_BUS: u16 = 3;
const CLAIM_BUS: u16 = 4;
const QUERY_BUS: u16 = 7;
const VALUE_BUS: u16 = 8;
const FOLD_BUS: u16 = 9;
const INDEX_BUS: u16 = 10;
const FINAL_BUS: u16 = 11;
const CELL_BUS: u16 = 12;
const TABLE_BUS: u16 = 13;
const EVAL_BUS: u16 = 14;
const TERM_BUS: u16 = 15;
const TREE_BUS: u16 = 16;
/// AIRs of the circuit proper (the rest are the test AIRs for the hashing side).
const CIRCUIT_AIRS: usize = 11;

struct Native {
    params: SystemParams,
    proof: Proof<SC>,
    is_sample: Vec<bool>,
    values: Vec<BabyBear>,
}

/// A real proof with two WHIR rounds (stacked height 2^16) and the native verifier's transcript.
fn native() -> &'static Native {
    static NATIVE: OnceLock<Native> = OnceLock::new();
    NATIVE.get_or_init(|| {
        let params = z0_recursion::inner_params(pq_app_params(16).unwrap());
        let engine = PqRefEngine::<SC>::new(params.clone());
        let (vk, proof) = InteractionsFixture11.keygen_and_prove(&engine);
        let mut recorder = P24DuplexSpongeRecorder::from(p24_perm());
        verify(engine.config(), &vk, &proof, &mut recorder).expect("native verification");
        let log = recorder.into_log();
        Native { params, proof, is_sample: log.samples().to_vec(), values: log.values().to_vec() }
    })
}

#[derive(Clone, Copy, PartialEq)]
enum Tamper {
    None,
    /// One opened cell of the initial round.
    Cell,
    /// One opened codeword value of a later round.
    Value,
}

struct WhirCircuit<RC> {
    native: &'static Native,
    layout: WhirLayout,
    whir_start: usize,
    whir: WhirWitness,
    fl: FinalLayout,
    fw: FinalWitness,
    tamper: Tamper,
    _outer: std::marker::PhantomData<RC>,
}

fn ext_u32(x: Ef10) -> Vec<u32> {
    coeffs(x).iter().map(|c| c.as_canonical_u32()).collect()
}

impl<RC: PqConfig> WhirCircuit<RC> {
    fn new(tamper: Tamper) -> Self {
        let native = native();
        let layout = WhirLayout::new(&native.params);
        let whir_start = native.values.len() - layout.len();
        let whir = whir_witness::<SC>(
            &native.params,
            &layout,
            &native.proof.whir_proof,
            &native.proof.stacking_proof.stacking_openings,
            &native.values[whir_start..],
        );
        let fl = FinalLayout::new(&native.params, &layout, whir_start, Self::widths(native).iter().sum());
        let fw = final_witness(&fl, &whir, &native.proof.whir_proof.final_poly, &native.values);
        Self { native, layout, whir_start, whir, fl, fw, tamper, _outer: std::marker::PhantomData }
    }

    fn widths(native: &Native) -> Vec<usize> {
        native.proof.stacking_proof.stacking_openings.iter().map(|v| v.len()).collect()
    }

    fn openings(&self) -> Vec<Ef10> {
        self.native.proof.stacking_proof.stacking_openings.iter().flatten().copied().collect()
    }

    fn log_domain(&self) -> usize {
        let p = &self.native.params;
        p.l_skip + p.n_stack + p.log_blowup
    }

    /// Merkle trees per query: every commitment in round 0, the folded codeword later.
    fn trees(&self) -> Vec<usize> {
        (0..self.layout.rounds.len()).map(|r| if r == 0 { Self::widths(self.native).len() } else { 1 }).collect()
    }

    /// How often every transcript position is looked up by the circuit.
    fn lookups(&self) -> Vec<u32> {
        let (fl, at) = (&self.fl, self.whir_start);
        let mut k = vec![0u32; self.native.values.len()];
        let mut add = |from: usize, len: usize, n: u32| {
            for i in 0..len {
                k[from + i] += n;
            }
        };
        let total = self.openings().len();
        // Initial claim and batching: mu twice, every stacking opening once.
        add(at + self.layout.mu, D, 2);
        add(at - total * D, total * D, 1);
        for round in &self.layout.rounds {
            for &(ev1, ev2, alpha) in &round.sumcheck {
                add(at + ev1, D, 1);
                add(at + ev2, D, 1);
                // The sumcheck row and every fold row of the round.
                add(at + alpha, D, 1 + round.num_queries as u32);
            }
            add(at + round.queries, round.num_queries, 1);
            // Batching: gamma and the out-of-domain value.
            add(at + round.gamma, D, 1);
            if let Some((_, _, y0)) = round.commit_z0_y0 {
                add(at + y0, D, 1);
            }
        }
        // Final check.
        add(fl.t_final_poly, D << fl.f, 1);
        for (m, &t) in fl.t_alpha.iter().enumerate() {
            add(t, D, if m >= fl.k { 2 } else { 1 });
        }
        for i in 0..fl.rounds - 1 {
            add(fl.t_z0[i], D, 1);
            add(fl.t_gamma[i], D, 1);
        }
        add(fl.t_u[0], D, 1);
        for i in fl.l_skip..fl.t {
            add(fl.t_u[i + 1 - fl.l_skip], D, 1);
        }
        for d in 0..fl.f {
            add(fl.t_u[fl.t + fl.f - d - fl.l_skip], D, 1 << d);
        }
        k
    }

    fn transcript_log_rows(&self) -> usize {
        transcript_rows(&self.native.is_sample).len().next_power_of_two().trailing_zeros() as usize
    }

    fn traces(&self) -> Vec<RowMajorMatrix<BabyBear>> {
        let n = self.native;
        let samples: Vec<Vec<BabyBear>> = self
            .layout
            .rounds
            .iter()
            .map(|r| (0..r.num_queries).map(|q| n.values[self.whir_start + r.queries + q]).collect())
            .collect();
        let rounds: Vec<SumcheckRound> = self.whir.rounds.iter().flat_map(|r| r.sumcheck.iter().copied()).collect();
        vec![
            transcript_trace(&n.is_sample, &n.values, self.transcript_log_rows()).0,
            initial_claim_trace(self.whir.mu, &self.openings()).0,
            initial_batch_trace(&self.layout, self.whir.mu, &n.proof.whir_proof.initial_round_opened_rows).0,
            sumcheck_trace(&rounds).0,
            query_trace(&self.layout, self.log_domain(), &samples).0,
            fold_trace(&self.layout, &self.whir).0,
            batch_trace(&self.layout, &self.whir).0,
            final_coeff_trace(&self.fw.final_poly),
            final_horner_trace(&self.fl, &self.fw).0,
            final_point_trace(&self.fl, &self.fw).0,
            final_mle_trace(&self.fl, &self.fw).0,
        ]
    }

    /// The hashing side: opened cells of the initial round (sent), opened values of the later
    /// rounds (sent), the index lookups of the Merkle binding.
    fn outside(&self) -> [DummyInteractionChip<RC>; 3] {
        let rows = &self.native.proof.whir_proof.initial_round_opened_rows;
        let widths = Self::widths(self.native);
        let coset = 1usize << self.layout.k_whir;
        let q0 = self.layout.rounds[0].num_queries;
        let mut cells: Vec<Vec<u32>> = Vec::new();
        for q in 0..q0 {
            for j in 0..coset {
                for (tree, &w) in widths.iter().enumerate() {
                    for c in 0..w {
                        cells.push(vec![q as u32, tree as u32, (j * w + c) as u32, rows[tree][q][j][c].as_canonical_u32()]);
                    }
                }
            }
        }
        let mut values: Vec<Vec<u32>> = Vec::new();
        let mut index: Vec<Vec<u32>> = Vec::new();
        let mut index_count: Vec<u32> = Vec::new();
        let trees = self.trees();
        for (r, round) in self.whir.rounds.iter().enumerate() {
            for (q, query) in round.queries.iter().enumerate() {
                index.push(vec![r as u32, q as u32, query.index as u32]);
                index_count.push(trees[r] as u32);
                if r > 0 {
                    for (j, v) in query.values.iter().enumerate() {
                        values.push([vec![r as u32, q as u32, j as u32], ext_u32(*v)].concat());
                    }
                }
            }
        }
        let bump = |x: &mut u32| *x = (*x + 1) % 2_013_265_921;
        match self.tamper {
            Tamper::Cell => bump(&mut cells[40][3]),
            Tamper::Value => bump(&mut values[40][6]),
            Tamper::None => {}
        }
        let chip = |bus: u16, count: Option<Vec<u32>>, mut fields: Vec<Vec<u32>>| {
            let width = fields[0].len();
            let mut count = count.unwrap_or_else(|| vec![1; fields.len()]);
            let n = fields.len().next_power_of_two();
            fields.resize(n, vec![0; width]);
            count.resize(n, 0);
            let mut c = DummyInteractionChip::new_without_partition(width, true, bus);
            c.load_data(DummyInteractionData { count, fields });
            c
        };
        [chip(CELL_BUS, None, cells), chip(VALUE_BUS, None, values), chip(INDEX_BUS, Some(index_count), index)]
    }
}

impl<RC: PqConfig> TestFixture<RC> for WhirCircuit<RC> {
    fn airs(&self) -> Vec<AirRef<RC>> {
        let (layout, at, fl) = (&self.layout, self.whir_start, &self.fl);
        let widths = Self::widths(self.native);
        let mut airs: Vec<AirRef<RC>> = vec![
            Arc::new(TranscriptAir::new(TRANSCRIPT_BUS, &self.native.is_sample, &self.lookups(), self.transcript_log_rows())),
            Arc::new(WhirInitialClaimAir::new(TRANSCRIPT_BUS, CLAIM_BUS, layout, at, widths.iter().sum())),
            Arc::new(WhirInitialBatchAir::new(TRANSCRIPT_BUS, CELL_BUS, VALUE_BUS, layout, at, &widths)),
            Arc::new(WhirSumcheckAir::new(TRANSCRIPT_BUS, CLAIM_BUS, layout, at)),
            Arc::new(WhirQueryAir::new(TRANSCRIPT_BUS, QUERY_BUS, INDEX_BUS, layout, at, self.log_domain(), &self.trees())),
            Arc::new(WhirFoldAir::new(TRANSCRIPT_BUS, QUERY_BUS, VALUE_BUS, FOLD_BUS, layout, at)),
            Arc::new(WhirBatchAir::new(TRANSCRIPT_BUS, CLAIM_BUS, FOLD_BUS, FINAL_BUS, layout, at)),
            Arc::new(FinalCoeffAir::new(TRANSCRIPT_BUS, TABLE_BUS, fl, fl.num_points() + 1)),
            Arc::new(FinalHornerAir::new(TABLE_BUS, EVAL_BUS, fl)),
            Arc::new(FinalPointAir::new(TRANSCRIPT_BUS, FINAL_BUS, EVAL_BUS, TERM_BUS, CLAIM_BUS, fl)),
            Arc::new(FinalMleAir::new(TRANSCRIPT_BUS, TABLE_BUS, TREE_BUS, TERM_BUS, fl)),
        ];
        assert_eq!(airs.len(), CIRCUIT_AIRS);
        airs.extend(self.outside().iter().map(|c| c.air()));
        airs
    }

    fn generate_proving_ctx(&self) -> ProvingContext<CpuColMajorBackend<RC>> {
        let mut per_air: Vec<(usize, AirProvingContext<CpuColMajorBackend<RC>>)> = self
            .traces()
            .iter()
            .enumerate()
            .map(|(i, t)| (i, AirProvingContext::simple(ColMajorMatrix::from_row_major(t), vec![])))
            .collect();
        for (i, c) in self.outside().iter().enumerate() {
            per_air.push((CIRCUIT_AIRS + i, c.generate_proving_ctx()));
        }
        ProvingContext::new(per_air)
    }
}

#[test]
fn whir_algebra_proves_and_verifies_as_one_circuit() {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(20).unwrap()));
    let fx = WhirCircuit::<SC>::new(Tamper::None);
    // The native acceptance condition holds for the replayed values.
    assert_eq!(fx.fw.acc, fx.whir.rounds.last().unwrap().claim_out);
    let (vk, proof) = fx.keygen_and_prove(&engine);
    engine.verify(&vk, &proof).expect("the WHIR algebra circuit verifies");
    let ctx = fx.generate_proving_ctx();
    let names = ["transcript", "initial claim", "initial batch", "sumcheck", "query", "fold", "batch", "coeff", "horner", "point", "mle"];
    let mut total = 0;
    for ((_, c), name) in ctx.per_trace.iter().zip(names) {
        let (w, h) = (c.common_main.width(), c.common_main.height());
        total += w * h;
        println!("{name}: {h} rows x {w} columns = {} cells", w * h);
    }
    println!("WHIR algebra circuit of the toy app proof: {total} main cells in {CIRCUIT_AIRS} AIRs");
}

fn accepted(tamper: Tamper) -> bool {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(20).unwrap()));
    let fx = WhirCircuit::<SC>::new(tamper);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (vk, proof) = fx.keygen_and_prove(&engine);
        engine.verify(&vk, &proof).is_ok()
    }));
    matches!(result, Ok(true))
}

/// The opened data enters only through the cell and value buses; with every other value bound to
/// the transcript, a changed opening changes a folded value and the final equation fails.
#[test]
fn a_wrong_opened_cell_is_refused() {
    assert!(!accepted(Tamper::Cell));
}

#[test]
fn a_wrong_opened_codeword_value_is_refused() {
    assert!(!accepted(Tamper::Value));
}

/// Bytes and times of this circuit under the node and root profiles, CPU reference engine:
///   cargo test --offline --release -p z0-recursion --test whir_circuit -- --ignored --nocapture measure
#[test]
#[ignore]
fn whir_algebra_circuit_profiles_measure() {
    fn run<RC: PqConfig>(name: &str, mut params: SystemParams) {
        // The root presets allow 18 stacked columns; this circuit has 22 at stacked height 2^20.
        // Measurement only: the estimator was not rerun for the wider stack.
        params.w_stack = params.w_stack.max(32);
        let params = z0_recursion::circuit_params(params);
        let queries: Vec<usize> = params.whir.rounds.iter().map(|r| r.num_queries).collect();
        let engine = PqRefEngine::<RC>::new(params);
        let fx = WhirCircuit::<RC>::new(Tamper::None);
        let (pk, vk) = fx.keygen(&engine);
        let t = std::time::Instant::now();
        let proof = fx.prove(&engine, &pk);
        let prove_s = t.elapsed().as_secs_f64();
        let t = std::time::Instant::now();
        engine.verify(&vk, &proof).unwrap();
        let verify_s = t.elapsed().as_secs_f64();
        eprintln!(
            "{name}: queries {queries:?}, {} bytes, prove {prove_s:.2} s, verify {verify_s:.3} s",
            proof.encode_to_vec().unwrap().len()
        );
    }
    run::<SC>("tree node: unique, poseidon2-24, rate 1/8, H 2^20", pq_app_params_compact(20).unwrap());
    run::<Pq128RootConfig>("root: unique, sha3-512, rate 1/8", pq_root_params_with_blowup(3).unwrap());
    run::<Pq128RootD52Config>(&format!("root: {PQ_JOHNSON_M2_D52}, rate 1/8"), pq_root_params_johnson_m2_d52(3).unwrap());
}
