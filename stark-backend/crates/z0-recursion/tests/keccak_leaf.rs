//! The leaf over proofs whose keys link AIRs to Keccak-f instances (feature `keccak-gkr`, the
//! format of payment suites 3 and 4): the circuit takes the Keccak GKR's layout from the key and
//! the trace heights, accepts the proofs the native verifier accepts, and its relations refuse
//! changed Keccak GKR messages.
//!
//!   cargo test --release -p z0-recursion --features keccak-gkr,shared-preprocessed,compact-proof --test keccak_leaf
#![cfg(feature = "keccak-gkr")]

use std::sync::Arc;

use openvm_stark_backend::{
    keygen::{types::MultiStarkVerifyingKey, MultiStarkKeygenBuilder},
    p3_air::{Air, AirBuilder, BaseAir, BaseAirWithPublicValues},
    p3_field::PrimeCharacteristicRing,
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    proof::Proof,
    prover::{AirProvingContext, ColMajorMatrix, DeviceDataTransporter},
    test_utils::{InteractionsFixture11, TestFixture},
    zk::{
        keccak_gkr::{keccak_circuit, KeccakGkrLayout},
        keccak_link::KeccakLink,
    },
    AirRef, PartitionedBaseAir, StarkEngine,
};
use openvm_stark_sdk::config::pq::{pq_app_params, PqRefEngine, F};
use p3_baby_bear::BabyBear;
use z0_recursion::{
    circuit::{Circuit, Options, VerifierCircuit, SC},
    ef10::{from_coeffs, Ef10, D},
    keccak::KeccakSection,
    stack::stack_replay,
    stack_final::claim_positions,
    whir_hash::HashBase,
    zk::program_offset,
};

const RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000, 0x000000000000808b, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800a, 0x800000008000000a, 0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

const ROT: [[u32; 5]; 5] = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]];

fn keccakf(a: &mut [u64; 25]) {
    for rc in RC {
        let c: [u64; 5] = core::array::from_fn(|x| a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]);
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = a[x + 5 * y].rotate_left(ROT[x][y]);
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
            }
        }
        a[0] ^= rc;
    }
}

/// 100 input limbs (the first 8 as byte pairs), 100 output limbs, a column of ones.
const WIDTH: usize = 209;
const ONE: usize = 208;

#[derive(Clone, Copy)]
struct LimbAir;

impl<T> BaseAir<T> for LimbAir {
    fn width(&self) -> usize {
        WIDTH
    }
}
impl<T> BaseAirWithPublicValues<T> for LimbAir {}
impl<T> PartitionedBaseAir<T> for LimbAir {}

impl<AB: AirBuilder> Air<AB> for LimbAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.row_slice(0).expect("row").to_vec();
        builder.assert_one(local[ONE].clone());
    }
}

fn link(air: usize) -> KeccakLink {
    let pre = (0..100).map(|i| if i < 8 { vec![(2 * i as u32, 1), (2 * i as u32 + 1, 256)] } else { vec![(i as u32 + 8, 1)] }).collect();
    let post = (0..100).map(|i| vec![(108 + i as u32, 1)]).collect();
    KeccakLink { air, pre, post }
}

fn limb(s: &[u64; 25], i: usize) -> u64 {
    (s[i / 4] >> (16 * (i % 4))) & 0xffff
}

fn limb_trace(log_h: usize, seed: u64) -> RowMajorMatrix<F> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut v = Vec::with_capacity(WIDTH << log_h);
    for _ in 0..1usize << log_h {
        let pre: [u64; 25] = core::array::from_fn(|_| next());
        let mut post = pre;
        keccakf(&mut post);
        for i in 0..8 {
            let l = limb(&pre, i);
            v.push(F::from_u64(l & 0xff));
            v.push(F::from_u64(l >> 8));
        }
        v.extend((8..100).map(|i| F::from_u64(limb(&pre, i))));
        v.extend((0..100).map(|i| F::from_u64(limb(&post, i))));
        v.push(F::ONE);
    }
    RowMajorMatrix::new(v, WIDTH)
}

/// A proof with the ZK layer of the interaction fixture and linked AIRs of the given
/// `(log height, seed)`, after the fixture's two AIRs.
fn linked_proof(linked: &[(usize, u64)]) -> (MultiStarkVerifyingKey<SC>, Proof<SC>) {
    let engine = PqRefEngine::<SC>::new(z0_recursion::inner_params(pq_app_params(16).unwrap()));
    let mut b = MultiStarkKeygenBuilder::new(engine.config().clone());
    let mut airs: Vec<AirRef<SC>> = TestFixture::<SC>::airs(&InteractionsFixture11);
    airs.extend(linked.iter().map(|_| Arc::new(LimbAir) as AirRef<SC>));
    for a in airs {
        b.add_required_air(a);
    }
    b.set_keccak_links((0..linked.len()).map(|i| link(2 + i)).collect());
    let pk = b.generate_pk().unwrap();
    let mut ctx = TestFixture::<SC>::generate_proving_ctx(&InteractionsFixture11);
    for (i, &(log_h, seed)) in linked.iter().enumerate() {
        ctx.per_trace.push((2 + i, AirProvingContext::simple(ColMajorMatrix::from_row_major(&limb_trace(log_h, seed)), vec![])));
    }
    let device = engine.device();
    let proof = engine.prove(&device.transport_pk_to_device(&pk), device.transport_proving_ctx_to_device(&ctx)).expect("proof");
    let vk = pk.get_vk();
    engine.verify(&vk, &proof).expect("native verification");
    assert!(proof.zk.keccak.is_some());
    (vk, proof)
}

fn ext(values: &[BabyBear], t: usize) -> Ef10 {
    from_coeffs(&core::array::from_fn(|k| values[t + k]))
}

/// The relations of the stacked reduction on the witness: the program's assertions, its final
/// sum against the last sumcheck claim, and the univariate round with the program's offset.
fn stack_relations(fx: &VerifierCircuit<SC>) -> bool {
    let prog = &fx.stack_program;
    let values = prog.eval(&fx.values);
    let zeros = prog.zeros.iter().all(|&z| values[z] == Ef10::ZERO);
    let last = prog.outputs.iter().find(|o| o.receive && o.prefix == [0, 1]).expect("final sum");
    let claims: Vec<(Ef10, Ef10)> = claim_positions(&fx.shape, &fx.bl).into_iter().map(|t| (ext(&fx.values, t), ext(&fx.values, t + D))).collect();
    let offset = program_offset(prog, &fx.values);
    let (_, uni) = stack_replay(&fx.sl, &claims, Some(offset), &fx.values);
    zeros && values[last.node] == fx.sw.last_claim && uni
}

fn section(fx: &VerifierCircuit<SC>) -> KeccakSection {
    fx.sl.zk.as_ref().and_then(|z| z.keccak.clone()).expect("the Keccak GKR section")
}

#[test]
fn the_section_has_the_native_shape() {
    for n in [2, 5, 10, 12] {
        let ks = KeccakSection::new(0, n);
        let native = KeccakGkrLayout::new(&keccak_circuit(), n);
        assert_eq!(ks.mask_len, native.len, "mask segment, 2^{n} instances");
        assert_eq!(ks.sent(), native.transcript_len(), "sent elements, 2^{n} instances");
        assert_eq!(ks.end, 2 + D * (ks.samples().len() + ks.sent()), "section length, 2^{n} instances");
    }
}

#[test]
fn linked_proofs_satisfy_the_leaf() {
    for linked in [&[(5, 1)][..], &[(5, 2), (4, 3)][..]] {
        let (vk, proof) = linked_proof(linked);
        let fx = VerifierCircuit::<SC>::from_proof(&vk, proof, &Options::default());
        let geo = fx.shape.zk.as_ref().and_then(|g| g.keccak.as_ref()).expect("Keccak geometry");
        assert_eq!(geo.traces.len(), linked.len());
        assert!(stack_relations(&fx), "relations of {linked:?}");
        let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(20).unwrap()));
        let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.debug(&fx.airs(), &fx.proving_ctx()))).is_ok();
        assert!(ok, "the circuit of {linked:?} holds");
    }
}

#[test]
fn changed_keccak_messages_break_the_relations() {
    let (vk, proof) = linked_proof(&[(5, 2), (4, 3)]);
    let opts = Options::default();
    let honest = VerifierCircuit::<SC>::from_proof(&vk, proof.clone(), &opts);
    assert!(stack_relations(&honest));
    let ks = section(&honest);
    let limb_opening = honest.bl.t_openings[honest.shape.zk.as_ref().unwrap().keccak.as_ref().unwrap().traces[1].trace][0][120];
    let input = ks.steps.last().unwrap();
    let cases: Vec<(&str, usize)> = vec![
        ("domain tag", ks.t_tag),
        ("instance count", ks.t_log_instances),
        ("output claim", ks.t_out),
        ("round value of the last layer", ks.steps[0].rounds[3].0 + D),
        ("read value of a middle layer", ks.steps[36].t_claims + D),
        ("last round of the input step", input.rounds.last().unwrap().0),
        ("input claim", input.t_claims),
        ("limb opening", limb_opening),
    ];
    for (what, t) in cases {
        let change = move |_: &mut Proof<SC>, values: &mut [BabyBear]| values[t] += BabyBear::ONE;
        let fx = VerifierCircuit::<SC>::build(&vk, proof.clone(), Some(&change), false, HashBase::default(), &opts);
        assert!(!stack_relations(&fx), "a changed {what} is refused");
    }
}
