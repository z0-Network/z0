//! The final WHIR check: the replay equals the native acceptance condition, and the four AIRs
//! prove it on the native transcript of a real proof.

use std::sync::{Arc, OnceLock};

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
    whir::{whir_witness, WhirLayout, WhirWitness},
    whir_final::{
        final_coeff_trace, final_horner_trace, final_mle_trace, final_point_trace, final_witness, FinalCoeffAir,
        FinalHornerAir, FinalLayout, FinalMleAir, FinalPointAir, FinalWitness,
    },
};

type SC = Pq128InnerConfig;
const TRANSCRIPT_BUS: u16 = 3;
const CLAIM_BUS: u16 = 4;
const FINAL_BUS: u16 = 11;
const TABLE_BUS: u16 = 13;
const EVAL_BUS: u16 = 14;
const TERM_BUS: u16 = 15;
const TREE_BUS: u16 = 16;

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

struct Setup {
    native: &'static Native,
    whir: WhirWitness,
    fl: FinalLayout,
    fw: FinalWitness,
}

fn setup() -> Setup {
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
    let total_width: usize = native.proof.stacking_proof.stacking_openings.iter().map(|v| v.len()).sum();
    let fl = FinalLayout::new(&native.params, &layout, whir_start, total_width);
    let fw = final_witness(&fl, &whir, &native.proof.whir_proof.final_poly, &native.values);
    Setup { native, whir, fl, fw }
}

#[test]
fn replay_equals_the_native_acceptance_condition() {
    let s = setup();
    assert!(s.fl.rounds >= 2, "the test proof has several WHIR rounds");
    // The native verifier accepts iff the right-hand side equals the last claim. The proof
    // verified natively, so this checks the whole replay: layout, challenges, folds, batching.
    assert_eq!(s.fw.acc, s.whir.rounds.last().unwrap().claim_out);
    // The stacked reduction's challenges sit where the layout says (all sampled).
    for &at in &s.fl.t_u {
        assert!(s.native.is_sample[at..at + D].iter().all(|&x| x));
    }
    println!(
        "final check: {} rounds, {} points, final polynomial 2^{}, {} alpha slots",
        s.fl.rounds,
        s.fl.num_points(),
        s.fl.f,
        s.fl.lmax
    );
}

#[test]
fn traces_equal_the_native_values() {
    let s = setup();
    let (_, h) = final_horner_trace(&s.fl, &s.fw);
    assert_eq!(h, s.fw.points.iter().map(|p| p.h).collect::<Vec<_>>());
    let (_, mle) = final_mle_trace(&s.fl, &s.fw);
    assert_eq!(mle, s.fw.prefix * s.fw.suffix);
    let (_, sum) = final_point_trace(&s.fl, &s.fw);
    assert_eq!(sum + mle, s.fw.acc);
}

#[derive(Clone, Copy, PartialEq)]
enum Tamper {
    None,
    /// A claim that is not the right-hand side.
    Claim,
    /// A wrong batching weight for one query.
    Weight,
    /// A wrong evaluation of the final polynomial at one point.
    Evaluation,
}

struct FinalFixture {
    s: Setup,
    tamper: Tamper,
}

fn ext_u32(x: Ef10) -> Vec<u32> {
    coeffs(x).iter().map(|c| c.as_canonical_u32()).collect()
}

impl FinalFixture {
    fn lookups(&self) -> Vec<u32> {
        let fl = &self.s.fl;
        let mut k = vec![0u32; self.s.native.values.len()];
        let mut add = |at: usize, n: u32| {
            for i in 0..D {
                k[at + i] += n;
            }
        };
        for c in 0..1usize << fl.f {
            add(fl.t_final_poly + c * D, 1);
        }
        for (m, &at) in fl.t_alpha.iter().enumerate() {
            // The prefix product reads every alpha, the point AIR the ones after the first round.
            add(at, if m >= fl.k { 2 } else { 1 });
        }
        for i in 0..fl.rounds - 1 {
            add(fl.t_z0[i], 1);
            add(fl.t_gamma[i], 1);
        }
        // u: the prefix rows read u_0 and u_cube[i], i >= l_skip; tree depth d reads
        // u_cube[t + f - 1 - d] once per node.
        add(fl.t_u[0], 1);
        for i in fl.l_skip..fl.t {
            add(fl.t_u[i + 1 - fl.l_skip], 1);
        }
        for d in 0..fl.f {
            add(fl.t_u[fl.t + fl.f - 1 - d + 1 - fl.l_skip], 1 << d);
        }
        k
    }

    fn transcript_log_rows(&self) -> usize {
        transcript_rows(&self.s.native.is_sample).len().next_power_of_two().trailing_zeros() as usize
    }

    /// The batching AIR's side of the final bus and the last claim.
    fn outside(&self) -> [DummyInteractionChip<SC>; 2] {
        let s = &self.s;
        let queries: Vec<_> = s.fw.points.iter().filter(|p| p.query.is_some()).collect();
        let n = queries.len().next_power_of_two();
        let mut count = vec![0u32; n];
        let mut weights = vec![vec![0u32; 3 + D]; n];
        for (i, p) in queries.iter().enumerate() {
            count[i] = 1;
            weights[i] = [vec![p.round as u32, p.query.unwrap() as u32, coeffs(p.z)[0].as_canonical_u32()], ext_u32(p.weight)].concat();
        }
        let mut claim = vec![[vec![s.fl.rounds as u32, 0], ext_u32(s.whir.rounds.last().unwrap().claim_out)].concat()];
        let bump = |x: &mut u32| *x = (*x + 1) % 2_013_265_921;
        match self.tamper {
            Tamper::Claim => bump(&mut claim[0][6]),
            Tamper::Weight => bump(&mut weights[17][5]),
            _ => {}
        }
        let chip = |width: usize, bus: u16, count: Vec<u32>, fields: Vec<Vec<u32>>| {
            let mut c = DummyInteractionChip::new_without_partition(width, true, bus);
            c.load_data(DummyInteractionData { count, fields });
            c
        };
        [chip(3 + D, FINAL_BUS, count, weights), chip(2 + D, CLAIM_BUS, vec![1], claim)]
    }
}

impl TestFixture<SC> for FinalFixture {
    fn airs(&self) -> Vec<AirRef<SC>> {
        let fl = &self.s.fl;
        let mut airs: Vec<AirRef<SC>> = vec![
            Arc::new(TranscriptAir::new(
                TRANSCRIPT_BUS,
                &self.s.native.is_sample,
                &self.lookups(),
                self.transcript_log_rows(),
            )),
            Arc::new(FinalCoeffAir::new(TRANSCRIPT_BUS, TABLE_BUS, fl, fl.num_points() + 1)),
            Arc::new(FinalHornerAir::new(TABLE_BUS, EVAL_BUS, fl)),
            Arc::new(FinalPointAir::new(TRANSCRIPT_BUS, FINAL_BUS, EVAL_BUS, TERM_BUS, CLAIM_BUS, fl)),
            Arc::new(FinalMleAir::new(TRANSCRIPT_BUS, TABLE_BUS, TREE_BUS, TERM_BUS, fl)),
        ];
        airs.extend(self.outside().iter().map(|c| c.air()));
        airs
    }

    fn generate_proving_ctx(&self) -> ProvingContext<CpuColMajorBackend<SC>> {
        let s = &self.s;
        let (transcript, _) = transcript_trace(&s.native.is_sample, &s.native.values, self.transcript_log_rows());
        let mut fw = s.fw.clone();
        if self.tamper == Tamper::Evaluation {
            // A wrong p(z) for one point, used consistently by the Horner and point traces.
            fw.points[5].h += Ef10::ONE;
        }
        let (mut horner, _) = final_horner_trace(&s.fl, &s.fw);
        if self.tamper == Tamper::Evaluation {
            // The last Horner row of point 5 claims the wrong value.
            let n = 1usize << s.fl.f;
            let at = (5 * n + n - 1) * horner.width;
            horner.values[at] += BabyBear::ONE;
        }
        let (point, _) = final_point_trace(&s.fl, &fw);
        let (mle, _) = final_mle_trace(&s.fl, &s.fw);
        let traces = [transcript, final_coeff_trace(&s.fw.final_poly), horner, point, mle];
        let mut per_air: Vec<(usize, AirProvingContext<CpuColMajorBackend<SC>>)> = traces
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

fn accepted(tamper: Tamper) -> bool {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(20).unwrap()));
    let fx = FinalFixture { s: setup(), tamper };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (vk, proof) = fx.keygen_and_prove(&engine);
        engine.verify(&vk, &proof).is_ok()
    }));
    matches!(result, Ok(true))
}

#[test]
fn final_check_proves_and_verifies_under_pq_engine() {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(20).unwrap()));
    let fx = FinalFixture { s: setup(), tamper: Tamper::None };
    let (vk, proof) = fx.keygen_and_prove(&engine);
    engine.verify(&vk, &proof).expect("the final check circuit verifies");
}

#[test]
fn final_check_refuses_a_wrong_claim() {
    assert!(!accepted(Tamper::Claim));
}

#[test]
fn final_check_refuses_a_wrong_weight_or_evaluation() {
    assert!(!accepted(Tamper::Weight));
    assert!(!accepted(Tamper::Evaluation));
}
