//! Keccak-f GKR, adversarial checks:
//!
//! * the prover's sign-word rounds and padding shortcut give the transcript of plain field tables;
//! * every committed Libra mask sums to zero, and a mask other than the committed one is refused;
//! * every revealed round coefficient moves with its own mask element, and nothing before it does;
//! * a mask fixed after the challenges forges a false permutation, so it must be bound first.
#![cfg(feature = "pq128")]

use openvm_stark_backend::{
    p3_field::{Field, PrimeCharacteristicRing},
    zk::keccak_gkr::*,
};
use openvm_stark_sdk::config::pq::{p24_duplex_sponge, Ef10, Pq128InnerConfig, F};
use rand::{rngs::StdRng, Rng, SeedableRng};

type SC = Pq128InnerConfig;
type EF = Ef10;

fn random_states(n: usize, rng: &mut StdRng) -> Vec<[u64; 25]> {
    (0..n).map(|_| core::array::from_fn(|_| rng.random())).collect()
}

fn dot(w: &[EF], v: &[EF]) -> EF {
    w.iter().zip(v).map(|(&a, &b)| a * b).sum()
}

/// Mask layout as the design states it: per step `(g_off, degs, a_off)`.
fn offsets(circuit: &Circuit, log_inst: usize) -> Vec<(usize, Vec<usize>, usize)> {
    let mut off = 1;
    let mut out = vec![];
    let mut push = |n: usize, d: usize, dl: usize, m: usize| {
        let mut degs = vec![d; n];
        degs[n - 1] = dl;
        let g_off = off;
        off += degs.iter().sum::<usize>();
        out.push((g_off, degs, off));
        off += m;
    };
    for layer in circuit.layers.iter().rev() {
        let dg = layer.gate.degree();
        push(layer.vars() + log_inst, 1 + dg, 1 + 2 * dg, layer.reads.len());
    }
    push(STATE_VARS + log_inst, 3, 5, 1);
    assert_eq!(off, KeccakGkrLayout::new(circuit, log_inst).len);
    out
}

fn check(circuit: &Circuit, log_inst: usize, proof: &KeccakGkrTranscript<EF>, mask: &[EF]) -> Result<(), String> {
    let mut tv = p24_duplex_sponge();
    let (functionals, _) =
        verify_keccak_gkr_steps::<SC, _>(&mut tv, circuit, log_inst, proof).map_err(|e| e.to_string())?;
    for (i, f) in functionals.iter().enumerate() {
        if dot(&f.weights, mask) != f.value {
            return Err(format!("mask functional {i}"));
        }
    }
    Ok(())
}

#[test]
fn optimised_and_dense_provers_agree() {
    let mut rng = StdRng::seed_from_u64(21);
    let circuit = keccak_circuit();
    let r = random_states(9, &mut rng);
    let zero = [0u64; 25];
    let cases: Vec<(usize, Vec<[u64; 25]>)> = vec![
        (0, vec![r[0]]),
        (1, vec![r[0]]),
        // no padding, but the last real instances are equal
        (2, vec![r[0], r[1], r[1], r[1]]),
        // a real zero state joins the padding run
        (3, vec![r[0], r[1], r[2], zero]),
        (3, r[..8].to_vec()),
        (4, r.clone()),
        // equal instances that are not at the end
        (3, vec![r[2], r[2], r[2], r[0], r[1]]),
    ];
    for (log_inst, states) in cases {
        let w = KeccakGkrWitness::new(&circuit, &states, log_inst);
        let layout = KeccakGkrLayout::new(&circuit, log_inst);
        let masks = KeccakGkrMasks::<EF>::sample::<F>(&layout, &mut rng);
        let a = prove_keccak_gkr_steps::<SC, _>(&mut p24_duplex_sponge(), &circuit, &masks, &w);
        let b = prove_keccak_gkr_steps_dense::<SC, _>(&mut p24_duplex_sponge(), &circuit, &masks, &w);
        assert_eq!(a.0, b.0, "transcript, {log_inst} {}", states.len());
        assert_eq!(a.1, b.1, "functionals");
        assert_eq!(a.2, b.2, "io claims");
        assert_eq!(check(&circuit, log_inst, &a.0, &masks.vector()), Ok(()));
    }
}

#[test]
fn committed_libra_masks_sum_to_zero() {
    let mut rng = StdRng::seed_from_u64(22);
    let circuit = keccak_circuit();
    let layout = KeccakGkrLayout::new(&circuit, 2);
    let v: Vec<EF> = KeccakGkrMasks::<EF>::sample::<F>(&layout, &mut rng).vector();
    assert_eq!(v.len(), layout.len);
    let masks = KeccakGkrMasks::from_vector(&layout, &v);
    assert!(masks.g.iter().all(|g| g.cube_sum().is_zero()));
    assert_eq!(masks.vector(), v);
}

#[test]
fn libra_mask_other_than_committed_is_refused() {
    let mut rng = StdRng::seed_from_u64(23);
    let circuit = keccak_circuit();
    let w = KeccakGkrWitness::new(&circuit, &random_states(3, &mut rng), 2);
    let layout = KeccakGkrLayout::new(&circuit, 2);
    let offs = offsets(&circuit, 2);
    let last = layout.num_steps() - 1;
    for s in [0, 1, 40, last] {
        // the linear or the quadratic coefficient of round 3 moved in the committed vector
        for k in [1usize, 2] {
            let masks = KeccakGkrMasks::<EF>::sample::<F>(&layout, &mut rng);
            let (proof, _, _) = prove_keccak_gkr_steps::<SC, _>(&mut p24_duplex_sponge(), &circuit, &masks, &w);
            let mut v = masks.vector();
            let (g_off, degs, _) = &offs[s];
            v[g_off + degs[..3].iter().sum::<usize>() + k - 1] += EF::ONE;
            assert_eq!(check(&circuit, 2, &proof, &v), Err(format!("mask functional {s}")), "step {s}");
        }
    }
}

/// Round values at `1..=d` as changed by one mask element.
fn diffs(a: &[EF], b: &[EF]) -> Vec<EF> {
    a.iter().zip(b).map(|(&x, &y)| y - x).collect()
}

#[test]
fn each_revealed_coefficient_has_its_own_mask() {
    let mut rng = StdRng::seed_from_u64(24);
    let circuit = keccak_circuit();
    let log_inst = 2;
    let w = KeccakGkrWitness::new(&circuit, &random_states(3, &mut rng), log_inst);
    let layout = KeccakGkrLayout::new(&circuit, log_inst);
    let offs = offsets(&circuit, log_inst);
    let v = KeccakGkrMasks::<EF>::sample::<F>(&layout, &mut rng).vector();
    let prove = |v: &[EF]| {
        let masks = KeccakGkrMasks::from_vector(&layout, v);
        prove_keccak_gkr_steps::<SC, _>(&mut p24_duplex_sponge(), &circuit, &masks, &w).0
    };
    let base = prove(&v);
    let half = EF::TWO.inverse();
    // Libra coefficient k >= 1 of round t: rounds before t and earlier steps keep their values,
    // round t moves by c (x^k - 1/2) with c != 0
    for (s, t) in [(0usize, 0usize), (5, 3), (30, 7), (72, 11), (72, 12)] {
        let (g_off, degs, _) = &offs[s];
        let t = t.min(degs.len() - 1);
        for k in 1..=degs[t] {
            let idx = g_off + degs[..t].iter().sum::<usize>() + k - 1;
            let mut v2 = v.clone();
            v2[idx] += EF::from_u64(3);
            let p = prove(&v2);
            assert_eq!(p.out_claim, base.out_claim);
            assert_eq!(p.steps[..s], base.steps[..s]);
            assert_eq!(p.steps[s].round_polys[..t], base.steps[s].round_polys[..t], "step {s} round {t} k {k}");
            let d = diffs(&base.steps[s].round_polys[t], &p.steps[s].round_polys[t]);
            let c = d[0] * (EF::ONE - half).inverse();
            assert!(!c.is_zero());
            for (x, &dx) in d.iter().enumerate() {
                let xe = EF::from_usize(x + 1);
                assert_eq!(dx, c * (xe.exp_u64(k as u64) - half), "step {s} round {t} k {k} x {}", x + 1);
            }
        }
    }
    // a read mask: no change before the last round of its step, which it does change
    for s in [0usize, 7, 72] {
        let (_, degs, a_off) = &offs[s];
        let n = degs.len();
        let mut v2 = v.clone();
        v2[*a_off] += EF::ONE;
        let p = prove(&v2);
        assert_eq!(p.steps[..s], base.steps[..s]);
        assert_eq!(p.steps[s].round_polys[..n - 1], base.steps[s].round_polys[..n - 1]);
        assert_ne!(p.steps[s].round_polys[n - 1], base.steps[s].round_polys[n - 1], "step {s}");
    }
    // b_out moves the output claim only
    let mut v2 = v.clone();
    v2[0] += EF::ONE;
    let p = prove(&v2);
    assert_eq!(p.out_claim, base.out_claim + EF::ONE);
}

#[test]
fn mask_fixed_after_the_challenges_forges_a_false_permutation() {
    let mut rng = StdRng::seed_from_u64(25);
    let circuit = keccak_circuit();
    let log_inst = 2;
    let states = random_states(4, &mut rng);
    let honest = KeccakGkrWitness::new(&circuit, &states, log_inst);
    let layer = 3 * 10 + 2;
    let mut w = honest.clone();
    w.layers[layer][32 + 3] ^= 1 << 17;
    w.recompute(&circuit, layer + 1);
    assert_ne!(w.output_words(&circuit), honest.output_words(&circuit));
    let layout = KeccakGkrLayout::new(&circuit, log_inst);
    let masks = KeccakGkrMasks::<EF>::sample::<F>(&layout, &mut rng);
    let (proof, _, io) = prove_keccak_gkr_steps::<SC, _>(&mut p24_duplex_sponge(), &circuit, &masks, &w);
    let s = NUM_LAYERS - 1 - layer;
    let mut mask = masks.vector();
    assert_eq!(check(&circuit, log_inst, &proof, &mask), Err(format!("mask functional {s}")));
    // the step verifier fixes every value the functionals must take from the transcript alone
    let (functionals, _) = verify_keccak_gkr_steps::<SC, _>(&mut p24_duplex_sponge(), &circuit, log_inst, &proof).unwrap();
    let f = &functionals[s];
    let i = f.weights.len() - 1;
    let fix = (f.value - dot(&f.weights, &mask)) * f.weights[i].inverse();
    mask[i] += fix;
    assert_eq!(check(&circuit, log_inst, &proof, &mask), Ok(()));
    // the moved element is a Libra coefficient of step `s` only, so the links still hold
    let out = w.output_words(&circuit);
    assert!(io.input.holds(&w.input, &mask) && io.output.holds(&out, &mask));
    assert_eq!(w.input, honest.input);
}

/// The same at the 1x2 payment size (557 permutations in 2^10), where the parallel paths run.
#[test]
#[ignore]
fn optimised_and_dense_provers_agree_at_payment_size() {
    let mut rng = StdRng::seed_from_u64(26);
    let circuit = keccak_circuit();
    let w = KeccakGkrWitness::new(&circuit, &random_states(557, &mut rng), 10);
    let layout = KeccakGkrLayout::new(&circuit, 10);
    let masks = KeccakGkrMasks::<EF>::sample::<F>(&layout, &mut rng);
    let a = prove_keccak_gkr_steps::<SC, _>(&mut p24_duplex_sponge(), &circuit, &masks, &w);
    let b = prove_keccak_gkr_steps_dense::<SC, _>(&mut p24_duplex_sponge(), &circuit, &masks, &w);
    assert_eq!(a.0, b.0);
    assert_eq!(a.1, b.1);
    assert_eq!(check(&circuit, 10, &a.0, &masks.vector()), Ok(()));
}

/// The step verifier alone refuses only shapes: every value check is in the mask functionals.
#[test]
fn step_verifier_alone_accepts_any_shaped_transcript() {
    let mut rng = StdRng::seed_from_u64(27);
    let circuit = keccak_circuit();
    let w = KeccakGkrWitness::new(&circuit, &random_states(2, &mut rng), 1);
    let layout = KeccakGkrLayout::new(&circuit, 1);
    let masks = KeccakGkrMasks::<EF>::sample::<F>(&layout, &mut rng);
    let (mut proof, _, _) = prove_keccak_gkr_steps::<SC, _>(&mut p24_duplex_sponge(), &circuit, &masks, &w);
    let mut u = || openvm_stark_backend::zk::masked_sumcheck::uniform_ext::<F, EF>(&mut rng);
    proof.out_claim = u();
    for s in proof.steps.iter_mut() {
        s.round_polys.iter_mut().flatten().for_each(|v| *v = u());
        s.claims.iter_mut().for_each(|v| *v = u());
    }
    assert!(verify_keccak_gkr_steps::<SC, _>(&mut p24_duplex_sponge(), &circuit, 1, &proof).is_ok());
    assert!(check(&circuit, 1, &proof, &masks.vector()).is_err());
}
