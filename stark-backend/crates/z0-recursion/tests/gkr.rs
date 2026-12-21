//! The GKR verifier: the replay accepts the transcript of a real proof where the native verifier
//! did, and the AIRs prove the whole reduction on that transcript.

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
    AirRef, StarkEngine, TranscriptHistory,
};
use openvm_stark_sdk::config::pq::{p24_perm, pq_app_params, P24DuplexSpongeRecorder, Pq128InnerConfig, PqRefEngine};
use p3_baby_bear::BabyBear;
use z0_recursion::{
    ef10::{coeffs, Ef10},
    gkr::{gkr_layer_trace, gkr_sumcheck_trace, gkr_witness, GkrLayerAir, GkrLayout, GkrSumcheckAir, GkrWitness},
    transcript::{transcript_rows, transcript_trace, TranscriptAir},
};

type SC = Pq128InnerConfig;
const TRANSCRIPT_BUS: u16 = 3;
const GKR_CLAIM_BUS: u16 = 23;
const GKR_OUT_BUS: u16 = 24;
const GKR_RESULT_BUS: u16 = 25;

struct Native {
    proof: Proof<SC>,
    is_sample: Vec<bool>,
    values: Vec<BabyBear>,
}

/// A plain proof in every build: these AIRs are the plain GKR verifier, which ZK-GKR replaces for
/// inner proofs with the ZK layer (`src/zk.rs`).
fn native() -> &'static Native {
    static NATIVE: OnceLock<Native> = OnceLock::new();
    NATIVE.get_or_init(|| {
        let engine = PqRefEngine::<SC>::new(pq_app_params(16).unwrap().with_plain());
        let (vk, proof) = InteractionsFixture11.keygen_and_prove(&engine);
        let mut recorder = P24DuplexSpongeRecorder::from(p24_perm());
        verify(engine.config(), &vk, &proof, &mut recorder).expect("native verification");
        let log = recorder.into_log();
        Native { proof, is_sample: log.samples().to_vec(), values: log.values().to_vec() }
    })
}

/// GKR starts where the transcript observes `q0_claim`.
fn layout() -> GkrLayout {
    let native = native();
    let gkr = &native.proof.gkr_proof;
    let q0 = coeffs(gkr.q0_claim);
    let starts: Vec<usize> = (0..native.values.len() - 10).filter(|&t| native.values[t..t + 10] == q0 && !native.is_sample[t]).collect();
    assert_eq!(starts.len(), 1);
    GkrLayout::new(starts[0], gkr.claims_per_layer.len())
}

#[test]
fn replay_accepts_the_native_transcript() {
    let native = native();
    let layout = layout();
    assert_eq!(&native.is_sample[layout.t_q0..layout.end], &layout.is_sample()[..]);
    let w = gkr_witness(&layout, &native.values).expect("the replay accepts what the native verifier accepted");
    let gkr = &native.proof.gkr_proof;
    for (l, c) in w.layers.iter().zip(&gkr.claims_per_layer) {
        assert_eq!(l.claims, [c.p_xi_0, c.q_xi_0, c.p_xi_1, c.q_xi_1]);
    }
    for (l, polys) in w.layers[1..].iter().zip(&gkr.sumcheck_polys) {
        assert_eq!(l.rounds.iter().map(|r| r.s).collect::<Vec<_>>(), *polys);
    }
    assert_eq!(w.xi.len(), layout.layers.len());
    println!(
        "gkr: {} layers, {} sumcheck rounds, {} transcript elements",
        layout.layers.len(),
        w.layers.iter().map(|l| l.rounds.len()).sum::<usize>(),
        layout.end - layout.t_q0
    );
    // A changed message is refused by the replay as by the native verifier.
    for t in [layout.t_q0, layout.layers[0].t_claims, layout.layers[3].t_rounds[1] + 10, layout.layers.last().unwrap().t_claims + 25] {
        let mut values = native.values.clone();
        values[t] += BabyBear::ONE;
        assert!(gkr_witness(&layout, &values).is_none(), "position {t}");
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Tamper {
    None,
    /// The user of the result expects another `p(xi)`.
    Result,
    /// A layer claim in the trace that is not the transcript's.
    LayerClaim,
    /// A sumcheck message in the trace that is not the transcript's.
    RoundPoly,
}

struct GkrFixture {
    native: &'static Native,
    layout: GkrLayout,
    w: GkrWitness,
    tamper: Tamper,
}

fn ext_u32(x: Ef10) -> Vec<u32> {
    coeffs(x).iter().map(|c| c.as_canonical_u32()).collect()
}

impl GkrFixture {
    fn new(tamper: Tamper) -> Self {
        let native = native();
        let layout = layout();
        let mut w = gkr_witness(&layout, &native.values).unwrap();
        match tamper {
            Tamper::LayerClaim => w.layers[2].claims[1] += Ef10::ONE,
            Tamper::RoundPoly => w.layers[4].rounds[2].s[1] += Ef10::ONE,
            _ => {}
        }
        Self { native, layout, w, tamper }
    }

    fn lookups(&self) -> Vec<u32> {
        let mut k = vec![0u32; self.native.values.len()];
        self.layout.add_lookups(&mut k);
        k
    }

    fn transcript_log_rows(&self) -> usize {
        transcript_rows(&self.native.is_sample).len().next_power_of_two().trailing_zeros() as usize
    }

    /// The batch-constraint side: it receives `p(xi)`, `q(xi)`.
    fn outside(&self) -> DummyInteractionChip<SC> {
        let mut result = [ext_u32(self.w.numer), ext_u32(self.w.denom)].concat();
        if self.tamper == Tamper::Result {
            result[4] = (result[4] + 1) % 2_013_265_921;
        }
        let mut chip = DummyInteractionChip::new_without_partition(result.len(), false, GKR_RESULT_BUS);
        chip.load_data(DummyInteractionData { count: vec![1], fields: vec![result] });
        chip
    }
}

impl TestFixture<SC> for GkrFixture {
    fn airs(&self) -> Vec<AirRef<SC>> {
        vec![
            Arc::new(TranscriptAir::new(TRANSCRIPT_BUS, &self.native.is_sample, &self.lookups(), self.transcript_log_rows())),
            Arc::new(GkrSumcheckAir::new(TRANSCRIPT_BUS, GKR_CLAIM_BUS, GKR_OUT_BUS, &self.layout)),
            Arc::new(GkrLayerAir::new(TRANSCRIPT_BUS, GKR_CLAIM_BUS, GKR_OUT_BUS, GKR_RESULT_BUS, &self.layout)),
            self.outside().air(),
        ]
    }

    fn generate_proving_ctx(&self) -> ProvingContext<CpuColMajorBackend<SC>> {
        let traces = [
            transcript_trace(&self.native.is_sample, &self.native.values, self.transcript_log_rows()).0,
            gkr_sumcheck_trace(&self.w),
            gkr_layer_trace(&self.w),
        ];
        let mut per_air: Vec<(usize, AirProvingContext<CpuColMajorBackend<SC>>)> = traces
            .iter()
            .enumerate()
            .map(|(i, t)| (i, AirProvingContext::simple(ColMajorMatrix::from_row_major(t), vec![])))
            .collect();
        per_air.push((3, self.outside().generate_proving_ctx()));
        ProvingContext::new(per_air)
    }
}

fn accepted(tamper: Tamper) -> bool {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(14).unwrap()));
    let fx = GkrFixture::new(tamper);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (vk, proof) = fx.keygen_and_prove(&engine);
        engine.verify(&vk, &proof).is_ok()
    }));
    matches!(result, Ok(true))
}

#[test]
fn gkr_proves_and_verifies() {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(14).unwrap()));
    let fx = GkrFixture::new(Tamper::None);
    let (vk, proof) = fx.keygen_and_prove(&engine);
    engine.verify(&vk, &proof).expect("the GKR circuit verifies");
}

#[test]
fn wrong_result_or_message_is_refused() {
    assert!(!accepted(Tamper::Result));
    assert!(!accepted(Tamper::LayerClaim));
    assert!(!accepted(Tamper::RoundPoly));
}
