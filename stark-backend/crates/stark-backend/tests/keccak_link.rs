//! The Keccak GKR inside full proofs (feature `keccak-gkr`): AIRs whose rows hold a Keccak-f input
//! and output state as 16-bit limbs, linked through the keys.
//!
//! * completeness: one linked AIR, and two linked AIRs of different heights with zero-state
//!   instances after them and an unlinked AIR; proofs verify, also from their bytes;
//! * refused: a row whose output is not Keccak-f of its input, a prover whose Keccak masks are not
//!   the committed ones, changed Keccak GKR elements, a missing Keccak section, flipped bytes.
#![cfg(all(feature = "keccak-gkr", feature = "pq128"))]

use std::sync::Arc;

use openvm_stark_backend::{
    codec::Encode,
    keygen::{types::MultiStarkProvingKey, MultiStarkKeygenBuilder},
    p3_air::{Air, AirBuilder, BaseAir, BaseAirWithPublicValues},
    p3_field::PrimeCharacteristicRing,
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    proof::Proof,
    prover::{AirProvingContext, ColMajorMatrix, DeviceDataTransporter, Prover, ProvingContext},
    test_utils::{
        dummy_airs::fib_air::{air::FibonacciAir, trace::generate_trace_rows},
    },
    zk::{keccak_link::KeccakLink, protocol::test_hooks},
    AirRef, PartitionedBaseAir, StarkEngine,
};
use openvm_stark_sdk::config::pq::{pq_app_params, Pq128InnerConfig, PqRefEngine, F};
use rand::{rngs::StdRng, Rng, SeedableRng};

type SC = Pq128InnerConfig;
type Engine = PqRefEngine<SC>;
type EF = <SC as openvm_stark_backend::StarkProtocolConfig>::EF;

const RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

const ROT: [[u32; 5]; 5] =
    [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]];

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

/// 100 input limbs, then 100 output limbs, then a column of ones. The input is split into byte
/// pairs in its first 8 limbs to exercise links with two terms.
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
    let pre = (0..100)
        .map(|i| if i < 8 { vec![(2 * i as u32, 1), (2 * i as u32 + 1, 256)] } else { vec![(i as u32 + 8, 1)] })
        .collect();
    let post = (0..100).map(|i| vec![(108 + i as u32, 1)]).collect();
    KeccakLink { air, pre, post }
}

fn limb(s: &[u64; 25], i: usize) -> u64 {
    (s[i / 4] >> (16 * (i % 4))) & 0xffff
}

/// Rows of random states; `bad` breaks the output of one row.
fn limb_trace(log_h: usize, seed: u64, bad: bool) -> RowMajorMatrix<F> {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut v = Vec::with_capacity(WIDTH << log_h);
    for row in 0..1usize << log_h {
        let pre: [u64; 25] = core::array::from_fn(|_| rng.random());
        let mut post = pre;
        keccakf(&mut post);
        if bad && row == 3 {
            post[7] ^= 1 << 20;
        }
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

fn engine() -> Engine {
    Engine::new(pq_app_params(12).unwrap())
}

fn keygen(engine: &Engine, airs: Vec<AirRef<SC>>, links: Vec<KeccakLink>) -> MultiStarkProvingKey<SC> {
    let mut b = MultiStarkKeygenBuilder::new(engine.config().clone());
    for a in airs {
        b.add_required_air(a);
    }
    b.set_keccak_links(links);
    b.generate_pk().unwrap()
}

fn prove(engine: &Engine, pk: &MultiStarkProvingKey<SC>, traces: Vec<(usize, RowMajorMatrix<F>, Vec<F>)>) -> Proof<SC> {
    let ctx = ProvingContext::new(
        traces
            .into_iter()
            .map(|(air, t, pv)| (air, AirProvingContext::simple(ColMajorMatrix::from_row_major(&t), pv)))
            .collect(),
    );
    let device = engine.device();
    let d_pk = device.transport_pk_to_device(pk);
    engine.prover().prove(&d_pk, device.transport_proving_ctx_to_device(&ctx)).unwrap()
}

struct Case {
    pk: MultiStarkProvingKey<SC>,
    traces: Vec<(usize, RowMajorMatrix<F>, Vec<F>)>,
}

fn one_air(bad: bool) -> Case {
    let e = engine();
    let pk = keygen(&e, vec![Arc::new(LimbAir)], vec![link(0)]);
    Case { pk, traces: vec![(0, limb_trace(5, 1, bad), vec![])] }
}

/// Linked AIRs 0 (2^5 rows) and 2 (2^4 rows), unlinked Fibonacci AIR 1: 48 instances of 64.
fn two_airs() -> Case {
    let e = engine();
    let airs: Vec<AirRef<SC>> = vec![Arc::new(LimbAir), Arc::new(FibonacciAir), Arc::new(LimbAir)];
    let pk = keygen(&e, airs, vec![link(0), link(2)]);
    let fib = generate_trace_rows::<F>(0, 1, 32);
    let pv = {
        let (mut a, mut b) = (0u64, 1u64);
        for _ in 1..32 {
            (a, b) = (b, (a + b) % 0x7800_0001);
        }
        vec![F::ZERO, F::ONE, F::from_u64(b)]
    };
    Case { pk, traces: vec![(0, limb_trace(5, 2, false), vec![]), (1, fib, pv), (2, limb_trace(4, 3, false), vec![])] }
}

fn verifies(e: &Engine, c: &Case, p: &Proof<SC>) -> bool {
    e.verify(&c.pk.get_vk(), p).is_ok()
}

fn roundtrip(c: &Case) -> Proof<SC> {
    let e = engine();
    let proof = prove(&e, &c.pk, c.traces.clone());
    assert!(proof.zk.keccak.is_some());
    let vk = c.pk.get_vk();
    e.verify(&vk, &proof).expect("verifies");
    let bytes = proof.encode_to_vec().unwrap();
    let decoded = Proof::<SC>::decode_from_bytes_using_vk(&vk.inner, &bytes).expect("decode");
    assert_eq!(decoded, proof);
    e.verify(&vk, &decoded).expect("decoded proof verifies");
    proof
}

#[test]
fn linked_proofs_verify() {
    roundtrip(&one_air(false));
    roundtrip(&two_airs());
}

#[test]
fn wrong_output_is_refused() {
    let c = one_air(true);
    let e = engine();
    let proof = prove(&e, &c.pk, c.traces.clone());
    assert!(!verifies(&e, &c, &proof));
}

#[test]
fn keccak_masks_other_than_committed_are_refused() {
    let c = one_air(false);
    let e = engine();
    let layout_len = {
        let p = prove(&e, &c.pk, c.traces.clone());
        assert!(verifies(&e, &c, &p));
        p.zk.keccak.as_ref().unwrap().steps.len()
    };
    assert_eq!(layout_len, 73);
    for i in [0usize, 1, 37, 400, 2000] {
        test_hooks::set_keccak_mask_shift(Some(i));
        let p = prove(&e, &c.pk, c.traces.clone());
        test_hooks::set_keccak_mask_shift(None);
        assert!(!verifies(&e, &c, &p), "shift {i}");
    }
}

#[test]
fn changed_keccak_elements_are_refused() {
    let c = two_airs();
    let e = engine();
    let proof = prove(&e, &c.pk, c.traces.clone());
    let n = proof.zk.keccak.as_ref().unwrap().steps.len();
    for s in [0, 1, n / 2, n - 1] {
        let mut p = proof.clone();
        p.zk.keccak.as_mut().unwrap().steps[s].round_polys[0][0] += EF::ONE;
        assert!(!verifies(&e, &c, &p), "round value, step {s}");
        let mut p = proof.clone();
        *p.zk.keccak.as_mut().unwrap().steps[s].claims.last_mut().unwrap() += EF::ONE;
        assert!(!verifies(&e, &c, &p), "read value, step {s}");
    }
    let mut p = proof.clone();
    p.zk.keccak.as_mut().unwrap().out_claim += EF::ONE;
    assert!(!verifies(&e, &c, &p));
    let mut p = proof.clone();
    p.zk.keccak = None;
    assert!(!verifies(&e, &c, &p));
}

#[test]
fn flipped_bytes_are_refused() {
    let c = one_air(false);
    let e = engine();
    let vk = c.pk.get_vk();
    let bytes = prove(&e, &c.pk, c.traces.clone()).encode_to_vec().unwrap();
    let mut rng = StdRng::seed_from_u64(9);
    let mut at: Vec<usize> = (0..64).map(|_| rng.random_range(0..bytes.len())).collect();
    at.extend([bytes.len() - 1, bytes.len() / 2]);
    for i in at {
        let mut b = bytes.clone();
        b[i] ^= 1 << rng.random_range(0..8);
        let ok = Proof::<SC>::decode_from_bytes_using_vk(&vk.inner, &b).map(|p| e.verify(&vk, &p).is_ok()).unwrap_or(false);
        assert!(!ok, "byte {i}");
    }
}

#[test]
fn keys_encode_with_their_links_and_unlinked_keys_keep_their_bytes() {
    let c = two_airs();
    let vk = c.pk.get_vk();
    let back: openvm_stark_backend::keygen::types::MultiStarkVerifyingKey<SC> =
        postcard::from_bytes(&postcard::to_allocvec(&vk).unwrap()).unwrap();
    assert_eq!(back.inner.keccak, vk.inner.keccak);
    assert_eq!(back.pre_hash, vk.pre_hash);
    let pk: MultiStarkProvingKey<SC> = postcard::from_bytes(&postcard::to_allocvec(&c.pk).unwrap()).unwrap();
    assert_eq!(pk.keccak, c.pk.keccak);

    let e = engine();
    let plain = keygen(&e, vec![Arc::new(LimbAir), Arc::new(FibonacciAir), Arc::new(LimbAir)], vec![]);
    let pv = plain.get_vk();
    let mut expect = postcard::to_allocvec(&pv.inner).unwrap();
    expect.extend(postcard::to_allocvec(&pv.pre_hash).unwrap());
    assert_eq!(postcard::to_allocvec(&pv).unwrap(), expect);
    assert_ne!(pv.pre_hash, vk.pre_hash);
    assert_eq!(openvm_stark_backend::keygen::compute_vk_pre_hash(e.config(), &vk.inner), vk.pre_hash);
}

#[test]
fn malformed_links_are_refused() {
    let c = one_air(false);
    let e = engine();
    let proof = prove(&e, &c.pk, c.traces.clone());
    let mut vk = c.pk.get_vk();
    vk.inner.keccak[0].pre[3][0].0 = 10_000;
    assert!(e.verify(&vk, &proof).is_err());
    let mut vk = c.pk.get_vk();
    vk.inner.keccak[0].post.pop();
    assert!(e.verify(&vk, &proof).is_err());
}

#[test]
fn estimator_counts_the_keccak_gkr() {
    use openvm_stark_backend::soundness::pq::{keccak_gkr_bits, PqEstimate, PqTarget};
    use openvm_stark_sdk::config::pq::p24_hash_spec;
    let c = one_air(false);
    let vk = c.pk.get_vk();
    let est = PqEstimate::estimate_for_vk(&vk, p24_hash_spec(), PqTarget::QROM_128);
    let k = keccak_gkr_bits(est.challenge_field_bits, 1, vk.inner.params.l_skip, est.workload.n_logup);
    assert!((est.challenge_field_bits - 309.07).abs() < 0.01);
    assert!(k > 299.0 && est.zk_masking_bits <= k);
    let e = engine();
    let plain = keygen(&e, vec![Arc::new(LimbAir)], vec![]).get_vk();
    let p = PqEstimate::estimate_for_vk(&plain, p24_hash_spec(), PqTarget::QROM_128);
    assert_eq!(p.security_bits, est.security_bits);
}
