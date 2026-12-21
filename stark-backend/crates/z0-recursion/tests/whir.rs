//! The WHIR transcript layout matches the native verifier's transcript, and the sumcheck-round AIR
//! proves the native claim updates, taking its values from the transcript AIR.

use std::sync::Arc;

use openvm_stark_backend::{
    p3_field::{PrimeCharacteristicRing, PrimeField32},
    proof::Proof,
    prover::{AirProvingContext, ColMajorMatrix, CpuColMajorBackend, ProvingContext},
    test_utils::{
        dummy_airs::interaction::dummy_interaction_air::{DummyInteractionChip, DummyInteractionData},
        InteractionsFixture11, TestFixture,
    },
    verifier::verify,
    AirRef, StarkEngine, SystemParams, TranscriptHistory,
};
use openvm_stark_sdk::config::pq::{p24_perm, pq_app_params, P24DuplexSpongeRecorder, Pq128InnerConfig, PqRefEngine};
use p3_baby_bear::BabyBear;
use z0_recursion::{
    ef10::{coeffs, Ef10, D},
    transcript::{transcript_rows, transcript_trace, TranscriptAir},
    whir::{sumcheck_trace, whir_witness, SumcheckRound, WhirLayout, WhirSumcheckAir, WhirWitness, COL_EV1},
};

type SC = Pq128InnerConfig;
const TRANSCRIPT_BUS: u16 = 3;
const CLAIM_BUS: u16 = 4;

struct Native {
    params: SystemParams,
    proof: Proof<SC>,
    is_sample: Vec<bool>,
    values: Vec<BabyBear>,
}

/// A real proof (two AIRs with interactions, stacked height 2^16: two WHIR rounds) and the native
/// verifier's transcript on it. Proved once per test binary.
fn native() -> &'static Native {
    static NATIVE: std::sync::OnceLock<Native> = std::sync::OnceLock::new();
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

struct Setup {
    native: &'static Native,
    layout: WhirLayout,
    whir_start: usize,
    witness: WhirWitness,
}

fn setup() -> Setup {
    let native = native();
    let layout = WhirLayout::new(&native.params);
    // WHIR is the last part of the transcript.
    let whir_start = native.values.len() - layout.len();
    assert_eq!(&native.is_sample[whir_start..], &layout.is_sample[..], "WHIR transcript layout");
    let witness = whir_witness::<SC>(
        &native.params,
        &layout,
        &native.proof.whir_proof,
        &native.proof.stacking_proof.stacking_openings,
        &native.values[whir_start..],
    );
    Setup { native, layout, whir_start, witness }
}

#[test]
fn layout_and_replay_match_the_native_transcript() {
    let s = setup();
    let queries: Vec<usize> = s.layout.rounds.iter().map(|r| r.num_queries).collect();
    println!(
        "WHIR: {} transcript operations from position {}, {} rounds, queries {:?}",
        s.layout.len(),
        s.whir_start,
        s.layout.rounds.len(),
        queries
    );
    assert_eq!(s.witness.rounds.len(), s.native.params.num_whir_rounds());
    for (r, round) in s.witness.rounds.iter().enumerate() {
        // The sumcheck rounds of a WHIR round chain.
        for w in round.sumcheck.windows(2) {
            let step = openvm_stark_backend::poly_common::interpolate_quadratic_at_012(
                &[w[0].claim - w[0].ev1, w[0].ev1, w[0].ev2],
                w[0].alpha,
            );
            assert_eq!(step, w[1].claim);
        }
        if r > 0 {
            assert_eq!(round.claim_in, s.witness.rounds[r - 1].claim_out);
        }
        for q in &round.queries {
            assert!(q.index < 1 << s.layout.rounds[r].query_bits);
        }
    }
}

fn all_rounds(w: &WhirWitness) -> Vec<SumcheckRound> {
    w.rounds.iter().flat_map(|r| r.sumcheck.iter().copied()).collect()
}

#[test]
fn sumcheck_trace_equals_native_claims() {
    let s = setup();
    let (_, outs) = sumcheck_trace(&all_rounds(&s.witness));
    let k = s.layout.k_whir;
    for (r, round) in s.witness.rounds.iter().enumerate() {
        assert_eq!(outs[r * k + k - 1], round.claim_after_sumcheck);
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Tamper {
    None,
    /// A sumcheck evaluation that is not the one in the transcript.
    Evaluation,
    /// A wrong claim entering a WHIR round.
    ClaimIn,
    /// A wrong claim leaving a WHIR round.
    ClaimOut,
}

struct SumcheckFixture {
    s: Setup,
    tamper: Tamper,
}

fn ext_u32(x: Ef10) -> Vec<u32> {
    coeffs(x).iter().map(|c| c.as_canonical_u32()).collect()
}

impl SumcheckFixture {
    /// Transcript lookups: the sumcheck AIR reads `ev1`, `ev2` and `alpha` of every round.
    fn lookups(&self) -> Vec<u32> {
        let mut k = vec![0u32; self.s.native.values.len()];
        for round in &self.s.layout.rounds {
            for &(ev1, ev2, alpha) in &round.sumcheck {
                for at in [ev1, ev2, alpha] {
                    for i in 0..D {
                        k[self.s.whir_start + at + i] += 1;
                    }
                }
            }
        }
        k
    }

    fn transcript_log_rows(&self) -> usize {
        transcript_rows(&self.s.native.is_sample).len().next_power_of_two().trailing_zeros() as usize
    }

    /// The other side of the claim bus: the claims entering (sent) and leaving (received) each
    /// WHIR round, as the query-batching logic will state them.
    fn claims(&self) -> (DummyInteractionChip<SC>, DummyInteractionChip<SC>) {
        let n = self.s.witness.rounds.len().next_power_of_two();
        let mut count = vec![0u32; n];
        let mut fields_in = vec![vec![0u32; 2 + D]; n];
        let mut fields_out = vec![vec![0u32; 2 + D]; n];
        for (r, round) in self.s.witness.rounds.iter().enumerate() {
            count[r] = 1;
            fields_in[r] = [vec![r as u32, 0], ext_u32(round.claim_in)].concat();
            fields_out[r] = [vec![r as u32, 1], ext_u32(round.claim_after_sumcheck)].concat();
        }
        match self.tamper {
            Tamper::ClaimIn => {
                let last = self.s.witness.rounds.len() - 1;
                fields_in[last][2] = (fields_in[last][2] + 1) % 2_013_265_921
            }
            Tamper::ClaimOut => fields_out[0][5] = (fields_out[0][5] + 1) % 2_013_265_921,
            _ => {}
        }
        let mut claim_in = DummyInteractionChip::new_without_partition(2 + D, true, CLAIM_BUS);
        claim_in.load_data(DummyInteractionData { count: count.clone(), fields: fields_in });
        let mut claim_out = DummyInteractionChip::new_without_partition(2 + D, false, CLAIM_BUS);
        claim_out.load_data(DummyInteractionData { count, fields: fields_out });
        (claim_in, claim_out)
    }
}

impl TestFixture<SC> for SumcheckFixture {
    fn airs(&self) -> Vec<AirRef<SC>> {
        let (claim_in, claim_out) = self.claims();
        vec![
            Arc::new(TranscriptAir::new(
                TRANSCRIPT_BUS,
                &self.s.native.is_sample,
                &self.lookups(),
                self.transcript_log_rows(),
            )),
            Arc::new(WhirSumcheckAir::new(TRANSCRIPT_BUS, CLAIM_BUS, &self.s.layout, self.s.whir_start)),
            claim_in.air(),
            claim_out.air(),
        ]
    }

    fn generate_proving_ctx(&self) -> ProvingContext<CpuColMajorBackend<SC>> {
        let (transcript, _) = transcript_trace(&self.s.native.is_sample, &self.s.native.values, self.transcript_log_rows());
        let (mut sumcheck, _) = sumcheck_trace(&all_rounds(&self.s.witness));
        if self.tamper == Tamper::Evaluation {
            let w = sumcheck.width;
            sumcheck.values[w + COL_EV1 + 3] += BabyBear::ONE;
        }
        let (claim_in, claim_out) = self.claims();
        ProvingContext::new(vec![
            (0, AirProvingContext::simple(ColMajorMatrix::from_row_major(&transcript), vec![])),
            (1, AirProvingContext::simple(ColMajorMatrix::from_row_major(&sumcheck), vec![])),
            (2, claim_in.generate_proving_ctx()),
            (3, claim_out.generate_proving_ctx()),
        ])
    }
}

fn accepted(tamper: Tamper) -> bool {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(14).unwrap()));
    let fx = SumcheckFixture { s: setup(), tamper };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (vk, proof) = fx.keygen_and_prove(&engine);
        engine.verify(&vk, &proof).is_ok()
    }));
    matches!(result, Ok(true))
}

#[test]
fn sumcheck_air_with_transcript_proves_and_verifies_under_pq_engine() {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(14).unwrap()));
    let fx = SumcheckFixture { s: setup(), tamper: Tamper::None };
    let (vk, proof) = fx.keygen_and_prove(&engine);
    engine.verify(&vk, &proof).expect("sumcheck + transcript proof verifies");
}

#[test]
fn evaluation_not_in_transcript_is_refused() {
    assert!(!accepted(Tamper::Evaluation));
}

#[test]
fn wrong_round_claims_are_refused() {
    assert!(!accepted(Tamper::ClaimIn));
    assert!(!accepted(Tamper::ClaimOut));
}

// ---------------------------------------------------------------------------------------------
// Query folding.
// ---------------------------------------------------------------------------------------------

use z0_recursion::whir::{fold_trace, WhirFoldAir};

const QUERY_BUS: u16 = 7;
const VALUE_BUS: u16 = 8;
const FOLD_BUS: u16 = 9;

#[test]
fn fold_trace_equals_native_binary_k_fold() {
    let s = setup();
    let (_, ys) = fold_trace(&s.layout, &s.witness);
    let native: Vec<Ef10> = s.witness.rounds.iter().flat_map(|r| r.queries.iter().map(|q| q.yi)).collect();
    assert_eq!(ys, native);
    assert!(native.len() > 100);
}

#[derive(Clone, Copy, PartialEq)]
enum FoldTamper {
    None,
    /// A coset value other than the one on the value bus.
    Value,
    /// A query point other than the one on the query bus.
    Point,
    /// A wrong folded value on the fold bus.
    Folded,
    /// A wrong query point `zi` on the fold bus.
    Zi,
}

struct FoldFixture {
    s: Setup,
    tamper: FoldTamper,
}

impl FoldFixture {
    /// Transcript lookups: every query row reads the `alpha`s of its round.
    fn lookups(&self) -> Vec<u32> {
        let mut k = vec![0u32; self.s.native.values.len()];
        for round in &self.s.layout.rounds {
            for &(_, _, alpha) in &round.sumcheck {
                for i in 0..D {
                    k[self.s.whir_start + alpha + i] += round.num_queries as u32;
                }
            }
        }
        k
    }

    fn transcript_log_rows(&self) -> usize {
        transcript_rows(&self.s.native.is_sample).len().next_power_of_two().trailing_zeros() as usize
    }

    /// The other sides of the query, value and fold buses.
    fn counterparts(&self) -> [DummyInteractionChip<SC>; 3] {
        let total: usize = self.s.witness.rounds.iter().map(|r| r.queries.len()).sum();
        let n = total.next_power_of_two();
        let coset = 1usize << self.s.layout.k_whir;
        let mut count = vec![0u32; n];
        let mut query = vec![vec![0u32; 3]; n];
        let mut fold = vec![vec![0u32; 3 + D]; n];
        let mut value_count = vec![0u32; n * coset];
        let mut value = vec![vec![0u32; 3 + D]; n * coset];
        let mut row = 0;
        for (r, round) in self.s.witness.rounds.iter().enumerate() {
            for (q, w) in round.queries.iter().enumerate() {
                count[row] = 1;
                query[row] = vec![r as u32, q as u32, w.zi_root.as_canonical_u32()];
                fold[row] = [vec![r as u32, q as u32, w.zi.as_canonical_u32()], ext_u32(w.yi)].concat();
                for (j, v) in w.values.iter().enumerate() {
                    value_count[row * coset + j] = 1;
                    value[row * coset + j] = [vec![r as u32, q as u32, j as u32], ext_u32(*v)].concat();
                }
                row += 1;
            }
        }
        let bump = |x: &mut u32| *x = (*x + 1) % 2_013_265_921;
        match self.tamper {
            FoldTamper::Value => bump(&mut value[5 * coset + 3][4]),
            FoldTamper::Point => bump(&mut query[5][2]),
            FoldTamper::Folded => bump(&mut fold[5][6]),
            FoldTamper::Zi => bump(&mut fold[5][2]),
            FoldTamper::None => {}
        }
        let mut query_chip = DummyInteractionChip::new_without_partition(3, true, QUERY_BUS);
        query_chip.load_data(DummyInteractionData { count: count.clone(), fields: query });
        let mut value_chip = DummyInteractionChip::new_without_partition(3 + D, true, VALUE_BUS);
        value_chip.load_data(DummyInteractionData { count: value_count, fields: value });
        let mut fold_chip = DummyInteractionChip::new_without_partition(3 + D, false, FOLD_BUS);
        fold_chip.load_data(DummyInteractionData { count, fields: fold });
        [query_chip, value_chip, fold_chip]
    }
}

impl TestFixture<SC> for FoldFixture {
    fn airs(&self) -> Vec<AirRef<SC>> {
        let [query, value, fold] = self.counterparts();
        vec![
            Arc::new(TranscriptAir::new(
                TRANSCRIPT_BUS,
                &self.s.native.is_sample,
                &self.lookups(),
                self.transcript_log_rows(),
            )),
            Arc::new(WhirFoldAir::new(TRANSCRIPT_BUS, QUERY_BUS, VALUE_BUS, FOLD_BUS, &self.s.layout, self.s.whir_start)),
            query.air(),
            value.air(),
            fold.air(),
        ]
    }

    fn generate_proving_ctx(&self) -> ProvingContext<CpuColMajorBackend<SC>> {
        let (transcript, _) = transcript_trace(&self.s.native.is_sample, &self.s.native.values, self.transcript_log_rows());
        let (fold_main, _) = fold_trace(&self.s.layout, &self.s.witness);
        let [query, value, fold] = self.counterparts();
        ProvingContext::new(vec![
            (0, AirProvingContext::simple(ColMajorMatrix::from_row_major(&transcript), vec![])),
            (1, AirProvingContext::simple(ColMajorMatrix::from_row_major(&fold_main), vec![])),
            (2, query.generate_proving_ctx()),
            (3, value.generate_proving_ctx()),
            (4, fold.generate_proving_ctx()),
        ])
    }
}

fn fold_accepted(tamper: FoldTamper) -> bool {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(16).unwrap()));
    let fx = FoldFixture { s: setup(), tamper };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (vk, proof) = fx.keygen_and_prove(&engine);
        engine.verify(&vk, &proof).is_ok()
    }));
    matches!(result, Ok(true))
}

#[test]
fn fold_air_with_transcript_proves_and_verifies_under_pq_engine() {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(16).unwrap()));
    let fx = FoldFixture { s: setup(), tamper: FoldTamper::None };
    let (vk, proof) = fx.keygen_and_prove(&engine);
    engine.verify(&vk, &proof).expect("fold + transcript proof verifies");
}

#[test]
fn wrong_fold_inputs_and_outputs_are_refused() {
    assert!(!fold_accepted(FoldTamper::Value));
    assert!(!fold_accepted(FoldTamper::Point));
    assert!(!fold_accepted(FoldTamper::Folded));
    assert!(!fold_accepted(FoldTamper::Zi));
}

// ---------------------------------------------------------------------------------------------
// Query indices.
// ---------------------------------------------------------------------------------------------

use z0_recursion::whir::{query_trace, WhirQueryAir, FIELD_BITS, LOW_BITS, QI_ACC, QI_BITS, QI_INDEX, QI_TOP, QUERY_WIDTH};

const INDEX_BUS: u16 = 10;
const BABYBEAR_P: u32 = 2_013_265_921;

fn log_domain(params: &SystemParams) -> usize {
    params.l_skip + params.n_stack + params.log_blowup
}

fn query_samples(s: &Setup) -> Vec<Vec<BabyBear>> {
    s.layout
        .rounds
        .iter()
        .map(|r| (0..r.num_queries).map(|q| s.native.values[s.whir_start + r.queries + q]).collect())
        .collect()
}

#[test]
fn query_trace_equals_native_indices() {
    let s = setup();
    let (_, out) = query_trace(&s.layout, log_domain(&s.native.params), &query_samples(&s));
    let native: Vec<(u64, BabyBear)> =
        s.witness.rounds.iter().flat_map(|r| r.queries.iter().map(|q| (q.index, q.zi_root))).collect();
    assert_eq!(out, native);
}

#[derive(Clone, Copy, PartialEq)]
enum QueryTamper {
    None,
    /// A wrong coset start on the query bus.
    Point,
    /// A wrong index on the index bus.
    Index,
    /// The sample decomposed as `s + p` (the same field element, other bits): a different index
    /// and point, consistently on every bus.
    NonCanonical,
}

struct QueryFixture {
    s: Setup,
    tamper: QueryTamper,
}

impl QueryFixture {
    fn trees(&self) -> Vec<usize> {
        (0..self.s.layout.rounds.len()).map(|r| if r == 0 { 3 } else { 1 }).collect()
    }

    fn lookups(&self) -> Vec<u32> {
        let mut k = vec![0u32; self.s.native.values.len()];
        for round in &self.s.layout.rounds {
            for q in 0..round.num_queries {
                k[self.s.whir_start + round.queries + q] += 1;
            }
        }
        k
    }

    fn transcript_log_rows(&self) -> usize {
        transcript_rows(&self.s.native.is_sample).len().next_power_of_two().trailing_zeros() as usize
    }

    /// The query trace and `(index, point)` per query, with the non-canonical decomposition
    /// applied to one query if asked.
    fn trace(&self) -> (openvm_stark_backend::p3_matrix::dense::RowMajorMatrix<BabyBear>, Vec<(u64, BabyBear)>) {
        use openvm_stark_backend::p3_field::TwoAdicField;
        let log_domain = log_domain(&self.s.native.params);
        let samples = query_samples(&self.s);
        let (mut trace, mut out) = query_trace(&self.s.layout, log_domain, &samples);
        if self.tamper == QueryTamper::NonCanonical {
            // A query of round 0 whose sample plus p still fits 31 bits and has other index bits.
            let bits = self.s.layout.rounds[0].query_bits;
            let mask = (1u64 << bits) - 1;
            let (at, v) = samples[0]
                .iter()
                .map(|s| s.as_canonical_u32())
                .enumerate()
                .find(|&(_, v)| (v as u64) + (BABYBEAR_P as u64) < (1 << 31) && ((v as u64 + BABYBEAR_P as u64) & mask) != (v as u64 & mask))
                .expect("a sample below 2^27 - 1");
            let big = v + BABYBEAR_P;
            let row = &mut trace.values[at * QUERY_WIDTH..(at + 1) * QUERY_WIDTH];
            let b = |i: usize| (big >> i) & 1;
            for i in 0..FIELD_BITS {
                row[QI_BITS + i] = BabyBear::from_u32(b(i));
            }
            row[QI_TOP] = BabyBear::from_u32(b(27) & b(28));
            row[QI_TOP + 1] = BabyBear::from_u32(b(29) & b(30));
            row[QI_TOP + 2] = BabyBear::from_u32(b(27) & b(28) & b(29) & b(30));
            let mut acc = BabyBear::ONE;
            for i in 0..LOW_BITS {
                if i < bits && b(i) == 1 {
                    acc *= BabyBear::two_adic_generator(log_domain - i);
                }
                row[QI_ACC + i] = acc;
            }
            let index = big as u64 & mask;
            row[QI_INDEX] = BabyBear::from_u64(index);
            out[at] = (index, acc);
        }
        (trace, out)
    }

    /// The other sides of the query bus (the fold AIR) and of the index bus (the path binding).
    fn counterparts(&self) -> [DummyInteractionChip<SC>; 2] {
        let (_, out) = self.trace();
        let n = out.len().next_power_of_two();
        let trees = self.trees();
        let mut count = vec![0u32; n];
        let mut index_count = vec![0u32; n];
        let mut query = vec![vec![0u32; 3]; n];
        let mut index = vec![vec![0u32; 3]; n];
        let mut row = 0;
        for (r, round) in self.s.layout.rounds.iter().enumerate() {
            for q in 0..round.num_queries {
                count[row] = 1;
                index_count[row] = trees[r] as u32;
                query[row] = vec![r as u32, q as u32, out[row].1.as_canonical_u32()];
                index[row] = vec![r as u32, q as u32, out[row].0 as u32];
                row += 1;
            }
        }
        match self.tamper {
            QueryTamper::Point => query[7][2] = (query[7][2] + 1) % BABYBEAR_P,
            QueryTamper::Index => index[7][2] ^= 1,
            _ => {}
        }
        let mut query_chip = DummyInteractionChip::new_without_partition(3, false, QUERY_BUS);
        query_chip.load_data(DummyInteractionData { count, fields: query });
        let mut index_chip = DummyInteractionChip::new_without_partition(3, true, INDEX_BUS);
        index_chip.load_data(DummyInteractionData { count: index_count, fields: index });
        [query_chip, index_chip]
    }
}

impl TestFixture<SC> for QueryFixture {
    fn airs(&self) -> Vec<AirRef<SC>> {
        let [query, index] = self.counterparts();
        vec![
            Arc::new(TranscriptAir::new(
                TRANSCRIPT_BUS,
                &self.s.native.is_sample,
                &self.lookups(),
                self.transcript_log_rows(),
            )),
            Arc::new(WhirQueryAir::new(
                TRANSCRIPT_BUS,
                QUERY_BUS,
                INDEX_BUS,
                &self.s.layout,
                self.s.whir_start,
                log_domain(&self.s.native.params),
                &self.trees(),
            )),
            query.air(),
            index.air(),
        ]
    }

    fn generate_proving_ctx(&self) -> ProvingContext<CpuColMajorBackend<SC>> {
        let (transcript, _) = transcript_trace(&self.s.native.is_sample, &self.s.native.values, self.transcript_log_rows());
        let (query_main, _) = self.trace();
        let [query, index] = self.counterparts();
        ProvingContext::new(vec![
            (0, AirProvingContext::simple(ColMajorMatrix::from_row_major(&transcript), vec![])),
            (1, AirProvingContext::simple(ColMajorMatrix::from_row_major(&query_main), vec![])),
            (2, query.generate_proving_ctx()),
            (3, index.generate_proving_ctx()),
        ])
    }
}

fn query_accepted(tamper: QueryTamper) -> bool {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(14).unwrap()));
    let fx = QueryFixture { s: setup(), tamper };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (vk, proof) = fx.keygen_and_prove(&engine);
        engine.verify(&vk, &proof).is_ok()
    }));
    matches!(result, Ok(true))
}

#[test]
fn query_air_with_transcript_proves_and_verifies_under_pq_engine() {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(14).unwrap()));
    let fx = QueryFixture { s: setup(), tamper: QueryTamper::None };
    let (vk, proof) = fx.keygen_and_prove(&engine);
    engine.verify(&vk, &proof).expect("query + transcript proof verifies");
}

#[test]
fn wrong_query_point_or_index_is_refused() {
    assert!(!query_accepted(QueryTamper::Point));
    assert!(!query_accepted(QueryTamper::Index));
}

#[test]
fn non_canonical_sample_bits_are_refused() {
    assert!(!query_accepted(QueryTamper::NonCanonical));
}

// ---------------------------------------------------------------------------------------------
// Query batching, and the WHIR round logic as one circuit.
// ---------------------------------------------------------------------------------------------

use openvm_stark_backend::{codec::Encode, prover::MatrixDimensions};
use openvm_stark_sdk::config::pq::{
    pq_app_params_compact, pq_root_params_johnson_m2_d52, pq_root_params_with_blowup, Pq128RootConfig, Pq128RootD52Config,
    PqConfig, PQ_JOHNSON_M2_D52,
};
use z0_recursion::whir::{batch_trace, WhirBatchAir};

const FINAL_BUS: u16 = 11;

#[test]
fn batch_trace_equals_native_round_claims() {
    let s = setup();
    let (_, claims) = batch_trace(&s.layout, &s.witness);
    let native: Vec<Ef10> = s.witness.rounds.iter().map(|r| r.claim_out).collect();
    assert_eq!(claims, native);
}

#[derive(Clone, Copy, PartialEq)]
enum CoreTamper {
    None,
    /// A wrong claim entering WHIR (the batched stacking openings).
    InitialClaim,
    /// A wrong claim leaving the last round (the input of the final check).
    FinalClaim,
    /// A wrong codeword value of one query.
    Value,
    /// A wrong batching weight handed to the final check.
    Weight,
}

/// The WHIR round logic as one circuit: transcript, sumcheck rounds, query indices, folding and
/// query batching, connected by their buses. What is still outside (the initial claim, the coset
/// values, the Merkle index binding, the final check) is stated by test AIRs.
struct WhirCoreFixture<RC> {
    s: Setup,
    tamper: CoreTamper,
    /// The configuration the circuit is proved under (the app proof inside is always `SC`).
    _outer: std::marker::PhantomData<RC>,
}

impl<RC: PqConfig> WhirCoreFixture<RC> {
    fn new(tamper: CoreTamper) -> Self {
        Self { s: setup(), tamper, _outer: std::marker::PhantomData }
    }

    fn trees(&self) -> Vec<usize> {
        (0..self.s.layout.rounds.len()).map(|r| if r == 0 { 2 } else { 1 }).collect()
    }

    fn lookups(&self) -> Vec<u32> {
        let at = self.s.whir_start;
        let mut k = vec![0u32; self.s.native.values.len()];
        for round in &self.s.layout.rounds {
            for &(ev1, ev2, alpha) in &round.sumcheck {
                for i in 0..D {
                    k[at + ev1 + i] += 1;
                    k[at + ev2 + i] += 1;
                    // The sumcheck row and every query row of the round.
                    k[at + alpha + i] += 1 + round.num_queries as u32;
                }
            }
            for q in 0..round.num_queries {
                k[at + round.queries + q] += 1;
            }
            for i in 0..D {
                k[at + round.gamma + i] += 1;
                if let Some((_, _, y0)) = round.commit_z0_y0 {
                    k[at + y0 + i] += 1;
                }
            }
        }
        k
    }

    fn transcript_log_rows(&self) -> usize {
        transcript_rows(&self.s.native.is_sample).len().next_power_of_two().trailing_zeros() as usize
    }

    /// Initial claim (sent), final claim (received), coset values (sent), index lookups, final
    /// weights (received).
    fn outside(&self) -> [DummyInteractionChip<RC>; 5] {
        let w = &self.s.witness;
        let total: usize = w.rounds.iter().map(|r| r.queries.len()).sum();
        let n = total.next_power_of_two();
        let coset = 1usize << self.s.layout.k_whir;
        let trees = self.trees();
        let mut initial = vec![[vec![0u32, 0], ext_u32(w.rounds[0].claim_in)].concat()];
        let last = w.rounds.len() - 1;
        let mut fin = vec![[vec![last as u32 + 1, 0], ext_u32(w.rounds[last].claim_out)].concat()];
        let mut count = vec![0u32; n];
        let mut index_count = vec![0u32; n];
        let mut index = vec![vec![0u32; 3]; n];
        let mut weight = vec![vec![0u32; 3 + D]; n];
        let mut value_count = vec![0u32; n * coset];
        let mut value = vec![vec![0u32; 3 + D]; n * coset];
        let mut row = 0;
        for (r, round) in w.rounds.iter().enumerate() {
            let mut gpow = round.gamma * round.gamma;
            for (q, query) in round.queries.iter().enumerate() {
                count[row] = 1;
                index_count[row] = trees[r] as u32;
                index[row] = vec![r as u32, q as u32, query.index as u32];
                weight[row] = [vec![r as u32, q as u32, query.zi.as_canonical_u32()], ext_u32(gpow)].concat();
                gpow *= round.gamma;
                for (j, v) in query.values.iter().enumerate() {
                    value_count[row * coset + j] = 1;
                    value[row * coset + j] = [vec![r as u32, q as u32, j as u32], ext_u32(*v)].concat();
                }
                row += 1;
            }
        }
        let bump = |x: &mut u32| *x = (*x + 1) % 2_013_265_921;
        match self.tamper {
            CoreTamper::InitialClaim => bump(&mut initial[0][3]),
            CoreTamper::FinalClaim => bump(&mut fin[0][3]),
            CoreTamper::Value => bump(&mut value[9 * coset + 2][5]),
            CoreTamper::Weight => bump(&mut weight[9][4]),
            CoreTamper::None => {}
        }
        let chip = |width: usize, send: bool, bus: u16, count: Vec<u32>, fields: Vec<Vec<u32>>| {
            let mut c = DummyInteractionChip::new_without_partition(width, send, bus);
            c.load_data(DummyInteractionData { count, fields });
            c
        };
        [
            chip(2 + D, true, CLAIM_BUS, vec![1], initial),
            chip(2 + D, false, CLAIM_BUS, vec![1], fin),
            chip(3 + D, true, VALUE_BUS, value_count, value),
            chip(3, true, INDEX_BUS, index_count, index),
            chip(3 + D, false, FINAL_BUS, count, weight),
        ]
    }
}

impl<RC: PqConfig> TestFixture<RC> for WhirCoreFixture<RC> {
    fn airs(&self) -> Vec<AirRef<RC>> {
        let (layout, at) = (&self.s.layout, self.s.whir_start);
        let mut airs: Vec<AirRef<RC>> = vec![
            Arc::new(TranscriptAir::new(
                TRANSCRIPT_BUS,
                &self.s.native.is_sample,
                &self.lookups(),
                self.transcript_log_rows(),
            )),
            Arc::new(WhirSumcheckAir::new(TRANSCRIPT_BUS, CLAIM_BUS, layout, at)),
            Arc::new(WhirQueryAir::new(
                TRANSCRIPT_BUS,
                QUERY_BUS,
                INDEX_BUS,
                layout,
                at,
                log_domain(&self.s.native.params),
                &self.trees(),
            )),
            Arc::new(WhirFoldAir::new(TRANSCRIPT_BUS, QUERY_BUS, VALUE_BUS, FOLD_BUS, layout, at)),
            Arc::new(WhirBatchAir::new(TRANSCRIPT_BUS, CLAIM_BUS, FOLD_BUS, FINAL_BUS, layout, at)),
        ];
        airs.extend(self.outside().iter().map(|c| c.air()));
        airs
    }

    fn generate_proving_ctx(&self) -> ProvingContext<CpuColMajorBackend<RC>> {
        let s = &self.s;
        let (transcript, _) = transcript_trace(&s.native.is_sample, &s.native.values, self.transcript_log_rows());
        let (sumcheck, _) = sumcheck_trace(&all_rounds(&s.witness));
        let (query, _) = query_trace(&s.layout, log_domain(&s.native.params), &query_samples(s));
        let (fold, _) = fold_trace(&s.layout, &s.witness);
        let (batch, _) = batch_trace(&s.layout, &s.witness);
        let mut per_air: Vec<(usize, AirProvingContext<CpuColMajorBackend<RC>>)> = [transcript, sumcheck, query, fold, batch]
            .iter()
            .enumerate()
            .map(|(i, t)| (i, AirProvingContext::simple(ColMajorMatrix::from_row_major(t), vec![])))
            .collect();
        for (i, c) in self.outside().iter().enumerate() {
            per_air.push((5 + i, c.generate_proving_ctx()));
        }
        ProvingContext::new(per_air)
    }
}

fn core_accepted(tamper: CoreTamper) -> bool {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(16).unwrap()));
    let fx = WhirCoreFixture::<SC>::new(tamper);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (vk, proof) = fx.keygen_and_prove(&engine);
        engine.verify(&vk, &proof).is_ok()
    }));
    matches!(result, Ok(true))
}

#[test]
fn whir_round_logic_proves_and_verifies_as_one_circuit() {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(16).unwrap()));
    let fx = WhirCoreFixture::<SC>::new(CoreTamper::None);
    let (vk, proof) = fx.keygen_and_prove(&engine);
    engine.verify(&vk, &proof).expect("the WHIR round circuit verifies");
    let cells: usize = fx.generate_proving_ctx().per_trace.iter().take(5).map(|(_, c)| c.common_main.width() * c.common_main.height()).sum();
    println!("WHIR round circuit (toy app proof): {cells} main cells in 5 AIRs");
}

#[test]
fn whir_round_logic_refuses_wrong_claims_and_values() {
    assert!(!core_accepted(CoreTamper::InitialClaim));
    assert!(!core_accepted(CoreTamper::FinalClaim));
    assert!(!core_accepted(CoreTamper::Value));
    assert!(!core_accepted(CoreTamper::Weight));
}

/// Bytes and times of the WHIR round circuit (of the toy app proof) under the node and root
/// profiles, CPU reference engine:
///   cargo test --offline --release -p z0-recursion --test whir -- --ignored --nocapture measure
#[test]
#[ignore]
fn whir_round_circuit_profiles_measure() {
    fn run<RC: PqConfig>(name: &str, params: SystemParams) {
        let queries: Vec<usize> = params.whir.rounds.iter().map(|r| r.num_queries).collect();
        let engine = PqRefEngine::<RC>::new(z0_recursion::circuit_params(params));
        let fx = WhirCoreFixture::<RC>::new(CoreTamper::None);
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

// ---------------------------------------------------------------------------------------------
// The initial round.
// ---------------------------------------------------------------------------------------------

use z0_recursion::whir::{initial_batch_trace, initial_claim_trace, WhirInitialBatchAir, WhirInitialClaimAir};

const CELL_BUS: u16 = 12;

fn stacking_openings(s: &Setup) -> Vec<Ef10> {
    s.native.proof.stacking_proof.stacking_openings.iter().flatten().copied().collect()
}

fn stacking_widths(s: &Setup) -> Vec<usize> {
    s.native.proof.stacking_proof.stacking_openings.iter().map(|v| v.len()).collect()
}

#[test]
fn initial_round_traces_equal_native() {
    let s = setup();
    let openings = stacking_openings(&s);
    // The openings are the last observed values before WHIR.
    for (c, o) in openings.iter().enumerate() {
        let at = s.whir_start - (openings.len() - c) * D;
        assert_eq!(&s.native.values[at..at + D], &coeffs(*o)[..]);
        assert!(s.native.is_sample[at..at + D].iter().all(|&x| !x));
    }
    let (_, claim) = initial_claim_trace(s.witness.mu, &openings);
    assert_eq!(claim, s.witness.rounds[0].claim_in);
    let (_, values) = initial_batch_trace(&s.layout, s.witness.mu, &s.native.proof.whir_proof.initial_round_opened_rows);
    let native: Vec<Vec<Ef10>> = s.witness.rounds[0].queries.iter().map(|q| q.values.clone()).collect();
    assert_eq!(values, native);
    println!("initial round: {} commitments, stacked widths {:?}", stacking_widths(&s).len(), stacking_widths(&s));
}

#[derive(Clone, Copy, PartialEq)]
enum InitialTamper {
    None,
    Claim,
    Cell,
    Value,
}

struct InitialFixture {
    s: Setup,
    tamper: InitialTamper,
}

impl InitialFixture {
    fn lookups(&self) -> Vec<u32> {
        let mut k = vec![0u32; self.s.native.values.len()];
        let total = stacking_openings(&self.s).len();
        for i in 0..D {
            // `mu` is read by both AIRs.
            k[self.s.whir_start + self.s.layout.mu + i] += 2;
        }
        for t in self.s.whir_start - total * D..self.s.whir_start {
            k[t] += 1;
        }
        k
    }

    fn transcript_log_rows(&self) -> usize {
        transcript_rows(&self.s.native.is_sample).len().next_power_of_two().trailing_zeros() as usize
    }

    /// The claim (received), the opened cells (sent) and the coset values (received).
    fn outside(&self) -> [DummyInteractionChip<SC>; 3] {
        let s = &self.s;
        let rows = &s.native.proof.whir_proof.initial_round_opened_rows;
        let widths = stacking_widths(s);
        let total: usize = widths.iter().sum();
        let queries = s.layout.rounds[0].num_queries;
        let coset = 1usize << s.layout.k_whir;
        let mut claim = vec![[vec![0u32, 0], ext_u32(s.witness.rounds[0].claim_in)].concat()];
        let n_cells = (queries * coset * total).next_power_of_two();
        let mut cell_count = vec![0u32; n_cells];
        let mut cells = vec![vec![0u32; 4]; n_cells];
        let n_values = (queries * coset).next_power_of_two();
        let mut value_count = vec![0u32; n_values];
        let mut values = vec![vec![0u32; 3 + D]; n_values];
        let mut at = 0;
        for q in 0..queries {
            for j in 0..coset {
                for (tree, &w) in widths.iter().enumerate() {
                    for c in 0..w {
                        cell_count[at] = 1;
                        cells[at] = vec![q as u32, tree as u32, (j * w + c) as u32, rows[tree][q][j][c].as_canonical_u32()];
                        at += 1;
                    }
                }
                value_count[q * coset + j] = 1;
                values[q * coset + j] = [vec![0, q as u32, j as u32], ext_u32(s.witness.rounds[0].queries[q].values[j])].concat();
            }
        }
        let bump = |x: &mut u32| *x = (*x + 1) % 2_013_265_921;
        match self.tamper {
            InitialTamper::Claim => bump(&mut claim[0][4]),
            InitialTamper::Cell => bump(&mut cells[11][3]),
            InitialTamper::Value => bump(&mut values[11][7]),
            InitialTamper::None => {}
        }
        let chip = |width: usize, send: bool, bus: u16, count: Vec<u32>, fields: Vec<Vec<u32>>| {
            let mut c = DummyInteractionChip::new_without_partition(width, send, bus);
            c.load_data(DummyInteractionData { count, fields });
            c
        };
        [
            chip(2 + D, false, CLAIM_BUS, vec![1], claim),
            chip(4, true, CELL_BUS, cell_count, cells),
            chip(3 + D, false, VALUE_BUS, value_count, values),
        ]
    }
}

impl TestFixture<SC> for InitialFixture {
    fn airs(&self) -> Vec<AirRef<SC>> {
        let (layout, at) = (&self.s.layout, self.s.whir_start);
        let widths = stacking_widths(&self.s);
        let mut airs: Vec<AirRef<SC>> = vec![
            Arc::new(TranscriptAir::new(
                TRANSCRIPT_BUS,
                &self.s.native.is_sample,
                &self.lookups(),
                self.transcript_log_rows(),
            )),
            Arc::new(WhirInitialClaimAir::new(TRANSCRIPT_BUS, CLAIM_BUS, layout, at, widths.iter().sum())),
            Arc::new(WhirInitialBatchAir::new(TRANSCRIPT_BUS, CELL_BUS, VALUE_BUS, layout, at, &widths)),
        ];
        airs.extend(self.outside().iter().map(|c| c.air()));
        airs
    }

    fn generate_proving_ctx(&self) -> ProvingContext<CpuColMajorBackend<SC>> {
        let s = &self.s;
        let (transcript, _) = transcript_trace(&s.native.is_sample, &s.native.values, self.transcript_log_rows());
        let (claim, _) = initial_claim_trace(s.witness.mu, &stacking_openings(s));
        let (batch, _) = initial_batch_trace(&s.layout, s.witness.mu, &s.native.proof.whir_proof.initial_round_opened_rows);
        let mut per_air: Vec<(usize, AirProvingContext<CpuColMajorBackend<SC>>)> = [transcript, claim, batch]
            .iter()
            .enumerate()
            .map(|(i, t)| (i, AirProvingContext::simple(ColMajorMatrix::from_row_major(t), vec![])))
            .collect();
        for (i, c) in self.outside().iter().enumerate() {
            per_air.push((3 + i, c.generate_proving_ctx()));
        }
        ProvingContext::new(per_air)
    }
}

fn initial_accepted(tamper: InitialTamper) -> bool {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(18).unwrap()));
    let fx = InitialFixture { s: setup(), tamper };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (vk, proof) = fx.keygen_and_prove(&engine);
        engine.verify(&vk, &proof).is_ok()
    }));
    matches!(result, Ok(true))
}

#[test]
fn initial_round_airs_prove_and_verify_under_pq_engine() {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(18).unwrap()));
    let fx = InitialFixture { s: setup(), tamper: InitialTamper::None };
    let (vk, proof) = fx.keygen_and_prove(&engine);
    engine.verify(&vk, &proof).expect("initial round proof verifies");
}

#[test]
fn initial_round_refuses_wrong_claim_cells_and_values() {
    assert!(!initial_accepted(InitialTamper::Claim));
    assert!(!initial_accepted(InitialTamper::Cell));
    assert!(!initial_accepted(InitialTamper::Value));
}
