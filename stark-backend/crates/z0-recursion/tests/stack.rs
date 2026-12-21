//! The stacked reduction up to its final sum: the replay satisfies the native univariate-round
//! check on a real proof, and the AIRs prove the claim chain on the native transcript.

use std::sync::{Arc, OnceLock};

use openvm_stark_backend::{
    p3_field::PrimeField32,
    proof::{column_openings_by_rot, Proof},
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
    stack::{stack_claim_trace, stack_uni_trace, stack_witness, StackClaimAir, StackLayout, StackUniAir, StackWitness},
    transcript::{transcript_rows, transcript_trace, TranscriptAir},
    whir::{sumcheck_trace, SumcheckRound, WhirLayout, WhirSumcheckAir},
};

type SC = Pq128InnerConfig;
const TRANSCRIPT_BUS: u16 = 3;
const OPENING_BUS: u16 = 20;
const STACK_BUS: u16 = 21;
const STACK_CLAIM_BUS: u16 = 22;

struct Native {
    params: SystemParams,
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
        Native { params, proof, is_sample: log.samples().to_vec(), values: log.values().to_vec() }
    })
}

struct Setup {
    native: &'static Native,
    sl: StackLayout,
    w: StackWitness,
}

fn setup() -> Setup {
    let native = native();
    let whir_start = native.values.len() - WhirLayout::new(&native.params).len();
    let total_width: usize = native.proof.stacking_proof.stacking_openings.iter().map(|v| v.len()).sum();
    let sl = StackLayout::new(&native.params, whir_start, total_width);
    // The layout matches the operations the native verifier performed.
    let ops = sl.is_sample(total_width);
    assert_eq!(&native.is_sample[sl.t_lambda..whir_start], &ops[..]);
    // The claims in native order. This proof has only common-main parts; which traces open their
    // rotation is a property of the AIRs, found here as the assignment for which the native
    // univariate-round check holds.
    let openings = &native.proof.batch_constraint_proof.column_openings;
    assert!(openings.iter().all(|parts| parts.len() == 1));
    let mut found = Vec::new();
    for mask in 0..1u32 << openings.len() {
        if openings.iter().enumerate().any(|(i, parts)| (mask >> i) & 1 == 1 && parts[0].len() % 2 == 1) {
            continue;
        }
        let claims: Vec<(Ef10, Ef10)> = openings
            .iter()
            .enumerate()
            .flat_map(|(i, parts)| column_openings_by_rot(&parts[0], (mask >> i) & 1 == 1))
            .collect();
        if let Some(w) = stack_witness(&sl, &claims, &native.values) {
            found.push(w);
        }
    }
    assert_eq!(found.len(), 1, "exactly one rotation assignment satisfies the native check");
    Setup { native, sl, w: found.pop().unwrap() }
}

#[test]
fn replay_satisfies_the_native_univariate_check() {
    let s = setup();
    let (_, s_0) = stack_claim_trace(&s.w);
    assert_eq!(s_0, s.w.s_0);
    let (_, sum, at_u0) = stack_uni_trace(&s.sl, &s.w);
    assert_eq!(sum * BabyBear::new(1 << s.sl.l_skip), s.w.s_0);
    assert_eq!(at_u0, s.w.first_claim);
    println!(
        "stacked reduction: {} claims, {} univariate coefficients, {} sumcheck rounds",
        s.w.t_claims.len(),
        s.sl.n_uni,
        s.sl.n_stack
    );
}

#[derive(Clone, Copy, PartialEq)]
enum Tamper {
    None,
    /// A column-opening claim that is not the one in the reduction.
    Opening,
    /// A wrong claim after the last round.
    LastClaim,
}

struct StackFixture {
    s: Setup,
    tamper: Tamper,
}

fn ext_u32(x: Ef10) -> Vec<u32> {
    coeffs(x).iter().map(|c| c.as_canonical_u32()).collect()
}

impl StackFixture {
    fn groups(&self) -> Vec<Vec<(usize, usize, usize)>> {
        vec![self.s.sl.rounds.clone()]
    }

    fn lookups(&self) -> Vec<u32> {
        let sl = &self.s.sl;
        let mut k = vec![0u32; self.s.native.values.len()];
        // lambda, the coefficients, u_0 once each; s(1), s(2), u_j of every round once.
        for t in sl.t_lambda..sl.t_openings {
            k[t] += 1;
        }
        k
    }

    fn transcript_log_rows(&self) -> usize {
        transcript_rows(&self.s.native.is_sample).len().next_power_of_two().trailing_zeros() as usize
    }

    /// The batch-constraint side (the claims, sent) and the final sum's side (the last claim,
    /// received).
    fn outside(&self) -> [DummyInteractionChip<SC>; 2] {
        let w = &self.s.w;
        let n = w.t_claims.len().next_power_of_two();
        let mut count = vec![0u32; n];
        let mut claims = vec![vec![0u32; 1 + 2 * D]; n];
        for (i, &(t0, t1)) in w.t_claims.iter().enumerate() {
            count[i] = 1;
            claims[i] = [vec![i as u32], ext_u32(t0), ext_u32(t1)].concat();
        }
        let mut last = vec![[vec![0u32, 1], ext_u32(w.last_claim)].concat()];
        let bump = |x: &mut u32| *x = (*x + 1) % 2_013_265_921;
        match self.tamper {
            Tamper::Opening => bump(&mut claims[1][3]),
            Tamper::LastClaim => bump(&mut last[0][5]),
            Tamper::None => {}
        }
        let mut claim_chip = DummyInteractionChip::new_without_partition(1 + 2 * D, true, OPENING_BUS);
        claim_chip.load_data(DummyInteractionData { count, fields: claims });
        let mut last_chip = DummyInteractionChip::new_without_partition(2 + D, false, STACK_CLAIM_BUS);
        last_chip.load_data(DummyInteractionData { count: vec![1], fields: last });
        [claim_chip, last_chip]
    }
}

impl TestFixture<SC> for StackFixture {
    fn airs(&self) -> Vec<AirRef<SC>> {
        let s = &self.s;
        let mut airs: Vec<AirRef<SC>> = vec![
            Arc::new(TranscriptAir::new(TRANSCRIPT_BUS, &s.native.is_sample, &self.lookups(), self.transcript_log_rows())),
            Arc::new(StackClaimAir::new(TRANSCRIPT_BUS, OPENING_BUS, STACK_BUS, &s.sl, s.w.t_claims.len())),
            Arc::new(StackUniAir::new(TRANSCRIPT_BUS, STACK_BUS, STACK_CLAIM_BUS, &s.sl)),
            Arc::new(WhirSumcheckAir::from_groups(TRANSCRIPT_BUS, STACK_CLAIM_BUS, &self.groups())),
        ];
        airs.extend(self.outside().iter().map(|c| c.air()));
        airs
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
        let (sumcheck, outs) = sumcheck_trace(&rounds);
        assert_eq!(*outs.last().unwrap(), s.w.last_claim);
        let traces = [
            transcript_trace(&s.native.is_sample, &s.native.values, self.transcript_log_rows()).0,
            stack_claim_trace(&s.w).0,
            stack_uni_trace(&s.sl, &s.w).0,
            sumcheck,
        ];
        let mut per_air: Vec<(usize, AirProvingContext<CpuColMajorBackend<SC>>)> = traces
            .iter()
            .enumerate()
            .map(|(i, t)| (i, AirProvingContext::simple(ColMajorMatrix::from_row_major(t), vec![])))
            .collect();
        for (i, c) in self.outside().iter().enumerate() {
            per_air.push((4 + i, c.generate_proving_ctx()));
        }
        ProvingContext::new(per_air)
    }
}

fn accepted(tamper: Tamper) -> bool {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(14).unwrap()));
    let fx = StackFixture { s: setup(), tamper };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (vk, proof) = fx.keygen_and_prove(&engine);
        engine.verify(&vk, &proof).is_ok()
    }));
    matches!(result, Ok(true))
}

#[test]
fn stacked_reduction_claim_chain_proves_and_verifies() {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(14).unwrap()));
    let fx = StackFixture { s: setup(), tamper: Tamper::None };
    let (vk, proof) = fx.keygen_and_prove(&engine);
    engine.verify(&vk, &proof).expect("the stacked reduction chain verifies");
}

#[test]
fn wrong_opening_or_last_claim_is_refused() {
    assert!(!accepted(Tamper::Opening));
    assert!(!accepted(Tamper::LastClaim));
}
