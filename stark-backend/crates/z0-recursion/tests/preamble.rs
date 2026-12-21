//! The preamble of a real proof (public values, a preprocessed trace, a cached part) is bound:
//! the layout generated from the verifying key matches the native transcript, the circuit of the
//! transcript AIR and the preamble AIR proves with the public values of the app proof as its
//! own, and another verifying key, shape or public value is refused.

use std::sync::Arc;

use openvm_stark_backend::{
    keygen::types::MultiStarkVerifyingKey,
    p3_field::PrimeCharacteristicRing,
    proof::Proof,
    prover::{AirProvingContext, ColMajorMatrix, CpuColMajorBackend, ProvingContext},
    test_utils::{MixtureFixture, TestFixture},
    verifier::verify,
    AirRef, StarkEngine, TranscriptHistory,
};
use openvm_stark_sdk::config::pq::{p24_perm, pq_app_params, P24DuplexSpongeRecorder, Pq128InnerConfig, PqRefEngine};
use p3_baby_bear::BabyBear;
use z0_recursion::{
    batch::BatchShape,
    preamble::{add_lookups, preamble_layout, preamble_trace, Bound, PreambleAir},
    transcript::{transcript_rows, transcript_trace, TranscriptAir},
};

type SC = Pq128InnerConfig;
const BUS: u16 = 3;

struct Native {
    vk: MultiStarkVerifyingKey<SC>,
    proof: Proof<SC>,
    is_sample: Vec<bool>,
    values: Vec<BabyBear>,
}

fn native() -> Native {
    let engine = PqRefEngine::<SC>::new(z0_recursion::inner_params(pq_app_params(16).unwrap()));
    let (vk, proof) = MixtureFixture::standard(8, engine.config().clone()).keygen_and_prove(&engine);
    let mut recorder = P24DuplexSpongeRecorder::from(p24_perm());
    verify(engine.config(), &vk, &proof, &mut recorder).expect("native verification");
    let log = recorder.into_log();
    Native { vk, proof, is_sample: log.samples().to_vec(), values: log.values().to_vec() }
}

fn layout(n: &Native) -> Vec<Bound> {
    let heights: Vec<Option<usize>> = n.proof.trace_vdata.iter().map(|v| v.as_ref().map(|v| v.log_height)).collect();
    preamble_layout(&n.vk, &heights)
}

#[test]
fn layout_matches_the_native_preamble() {
    let n = native();
    let layout = layout(&n);
    let heights: Vec<Option<usize>> = n.proof.trace_vdata.iter().map(|v| v.as_ref().map(|v| v.log_height)).collect();
    // The preamble ends where the first challenge is sampled.
    assert_eq!(layout.len(), BatchShape::new(&n.vk.inner, &heights).preamble);
    assert!(n.is_sample[..layout.len()].iter().all(|&s| !s));
    assert!(n.is_sample[layout.len()]);
    let public: Vec<BabyBear> = n.proof.public_values.iter().flatten().copied().collect();
    let (mut consts, mut commitments) = (0, 0);
    for (t, b) in layout.iter().enumerate() {
        match *b {
            Bound::Const(c) => {
                assert_eq!(n.values[t], c, "constant at {t}");
                consts += 1;
            }
            Bound::Public(k) => assert_eq!(n.values[t], public[k], "public value {k}"),
            Bound::Commitment => commitments += 1,
        }
    }
    assert_eq!(n.values[16..32], n.proof.common_main_commit[..]);
    assert_eq!(preamble_trace(&layout, &n.values).1, public);
    assert!(!public.is_empty());
    // The vk pre-hash, a preprocessed commitment and at least one height; a cached commitment.
    assert!(consts > 32 && commitments >= 32);
    println!("preamble: {} elements, {consts} constants, {} public values, {commitments} commitment elements", layout.len(), public.len());
}

#[derive(Clone, Copy)]
enum Tamper {
    None,
    /// The circuit is built for another vk pre-hash.
    PreHash,
    /// The circuit is built for another log height or preprocessed commitment.
    Shape,
    /// The circuit states another public value.
    Public,
}

struct Fixture {
    n: Native,
    tamper: Tamper,
}

impl Fixture {
    fn layout(&self) -> Vec<Bound> {
        let mut layout = layout(&self.n);
        let bump = |b: &mut Bound| match b {
            Bound::Const(c) => *c += BabyBear::ONE,
            _ => unreachable!(),
        };
        match self.tamper {
            Tamper::PreHash => bump(&mut layout[3]),
            Tamper::Shape => bump(layout[32..].iter_mut().find(|b| matches!(b, Bound::Const(_))).unwrap()),
            _ => {}
        }
        layout
    }

    fn lookups(&self) -> Vec<u32> {
        let mut k = vec![0u32; self.n.values.len()];
        add_lookups(&self.layout(), &mut k);
        k
    }

    fn log_rows(&self) -> usize {
        transcript_rows(&self.n.is_sample).len().next_power_of_two().trailing_zeros() as usize
    }
}

impl TestFixture<SC> for Fixture {
    fn airs(&self) -> Vec<AirRef<SC>> {
        vec![
            Arc::new(TranscriptAir::new(BUS, &self.n.is_sample, &self.lookups(), self.log_rows())),
            Arc::new(PreambleAir::new(BUS, &self.layout())),
        ]
    }

    fn generate_proving_ctx(&self) -> ProvingContext<CpuColMajorBackend<SC>> {
        let (transcript, _) = transcript_trace(&self.n.is_sample, &self.n.values, self.log_rows());
        let (trace, mut public) = preamble_trace(&self.layout(), &self.n.values);
        if matches!(self.tamper, Tamper::Public) {
            *public.last_mut().unwrap() += BabyBear::ONE;
        }
        ProvingContext::new(vec![
            (0, AirProvingContext::simple(ColMajorMatrix::from_row_major(&transcript), vec![])),
            (1, AirProvingContext::simple(ColMajorMatrix::from_row_major(&trace), public)),
        ])
    }
}

#[test]
fn preamble_circuit_proves_with_the_app_public_values() {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(14).unwrap()));
    let fx = Fixture { n: native(), tamper: Tamper::None };
    let (vk, proof) = fx.keygen_and_prove(&engine);
    engine.verify(&vk, &proof).expect("the preamble circuit verifies");
    // The public values of the circuit are those of the app proof.
    let app: Vec<BabyBear> = fx.n.proof.public_values.iter().flatten().copied().collect();
    assert_eq!(proof.public_values[1], app);
}

fn refused(tamper: Tamper) {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(14).unwrap()));
    let fx = Fixture { n: native(), tamper };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (vk, proof) = fx.keygen_and_prove(&engine);
        engine.verify(&vk, &proof).is_ok()
    }));
    assert!(!matches!(result, Ok(true)), "a wrong preamble must not verify");
}

#[test]
fn another_vk_pre_hash_is_refused() {
    refused(Tamper::PreHash);
}

#[test]
fn another_shape_constant_is_refused() {
    refused(Tamper::Shape);
}

#[test]
fn another_public_value_is_refused() {
    refused(Tamper::Public);
}
