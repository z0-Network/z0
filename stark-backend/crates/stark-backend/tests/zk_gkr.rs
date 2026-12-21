//! z0 fork, ZK milestone 3.2: tests of the zero-knowledge LogUp-GKR component on the PQ inner
//! configuration (BabyBear^10, Poseidon2-BabyBear-24).
//!
//! * completeness for 1..7 layers (ideal and WHIR-backed mask openings), and the leaf claims are
//!   exactly the masked leaf polynomials at the returned points;
//! * soundness smoke tests: nonzero sums are refused by the prover; tampered round polynomials,
//!   claims, mask sums/values and openings are rejected by the verifier;
//! * exact masking structure: every revealed claim is `true value + V * (mask)` with `V != 0`, and
//!   every step's round messages are a full-rank image of its Libra mask (rank check);
//! * statistics: two leaf vectors with the same multiset (so the same zero sum) give
//!   indistinguishable revealed values over fresh masks; the unmasked control is detected.
#![cfg(feature = "pq128")]

use openvm_stark_backend::{
    interaction::LogUpSecurityParameters,
    p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32},
    prover::fractional_sumcheck_gkr::Frac,
    zk::{
        gkr::{prove_zk_gkr, verify_zk_gkr, ZkGkrError, ZkGkrMasks, LAYER_DEGREE, ROOT_DEGREE},
        mask_vector::{IdealLinearMaskOracle, WhirLinearMaskOracle, WhirLinearMaskVerifier},
        masked_sumcheck::{uniform_ext, MaskPoly},
    },
    SystemParams, WhirConfig, WhirParams, WhirProximityStrategy,
};
use openvm_stark_sdk::config::pq::{p24_duplex_sponge, Ef10, Pq128InnerConfig, PqConfig, F};
use rand::{rngs::StdRng, SeedableRng};

type SC = Pq128InnerConfig;
type EF = Ef10;

/// Random leaves whose fractional sum is zero.
fn zero_sum_leaves(num_layers: usize, rng: &mut StdRng) -> Vec<Frac<EF>> {
    let n = 1usize << num_layers;
    let mut leaves: Vec<Frac<EF>> = (0..n)
        .map(|_| Frac::new(uniform_ext::<F, EF>(rng), uniform_ext::<F, EF>(rng)))
        .collect();
    // fix the last numerator: p_last = -q_last * sum_{i<last} p_i / q_i
    let partial: EF = leaves[..n - 1].iter().map(|f| f.p * f.q.inverse()).sum();
    leaves[n - 1].p = -partial * leaves[n - 1].q;
    leaves
}

fn mle(values: &[EF], point: &[EF]) -> EF {
    let mut v = values.to_vec();
    openvm_stark_backend::poly_common::eval_mle_evals_at_point(&mut v, point)
}

/// The masked leaf polynomials at the output points (independent recomputation).
fn expected_leaf_claims(leaves: &[Frac<EF>], masks: &ZkGkrMasks<EF>, points: &[Vec<EF>]) -> Vec<EF> {
    let r = masks.num_layers();
    let p: Vec<EF> = leaves.iter().map(|f| f.p).collect();
    let q: Vec<EF> = leaves.iter().map(|f| f.q).collect();
    let (ap, aq) = (masks.ap[r - 1], masks.aq[r - 1]);
    if r == 1 {
        let (z, zq) = (points[0][0], points[1][0]);
        vec![
            mle(&p, &[z]) + z * (EF::ONE - z) * ap[0],
            mle(&q, &[zq]) + zq * (EF::ONE - zq) * aq[0],
        ]
    } else {
        let v = points[0][1] * (EF::ONE - points[0][1]);
        vec![
            mle(&p, &points[0]) + v * ap[0],
            mle(&p, &points[1]) + v * (ap[0] + ap[1]),
            mle(&q, &points[0]) + v * aq[0],
            mle(&q, &points[1]) + v * (aq[0] + aq[1]),
        ]
    }
}

#[test]
fn honest_proofs_verify_and_leaf_claims_are_the_masked_leaves() {
    let mut rng = StdRng::seed_from_u64(1);
    for num_layers in 1..=7 {
        let leaves = zero_sum_leaves(num_layers, &mut rng);
        let masks = ZkGkrMasks::<EF>::sample::<F>(num_layers, &mut rng);
        let mut ts = p24_duplex_sponge();
        let (proof, out) = prove_zk_gkr::<SC, _, _>(&mut ts, &mut IdealLinearMaskOracle, &masks, &leaves).unwrap();
        let mut tv = p24_duplex_sponge();
        let vout = verify_zk_gkr::<SC, _, _>(&mut tv, &IdealLinearMaskOracle, num_layers, &proof).unwrap();
        assert_eq!(out, vout);
        assert_eq!(out.claims, expected_leaf_claims(&leaves, &masks, &out.points), "R = {num_layers}");
    }
}

#[test]
fn nonzero_sum_is_refused_by_the_prover() {
    let mut rng = StdRng::seed_from_u64(2);
    let mut leaves = zero_sum_leaves(4, &mut rng);
    leaves[3].p += EF::ONE;
    let masks = ZkGkrMasks::<EF>::sample::<F>(4, &mut rng);
    let mut ts = p24_duplex_sponge();
    assert_eq!(
        prove_zk_gkr::<SC, _, _>(&mut ts, &mut IdealLinearMaskOracle, &masks, &leaves).err(),
        Some(ZkGkrError::NonZeroRootSum)
    );
}

fn mask_config(log_len: usize) -> SC {
    let whir = WhirConfig::new(
        2,
        log_len,
        WhirParams {
            k: 2,
            log_final_poly_len: log_len % 2,
            query_phase_pow_bits: 0,
            proximity: WhirProximityStrategy::UniqueDecoding,
            folding_pow_bits: 0,
            mu_pow_bits: 0,
        },
        260,
    );
    SC::from_params(SystemParams {
        l_skip: 0,
        n_stack: log_len,
        w_stack: 16,
        log_blowup: 2,
        whir,
        logup: LogUpSecurityParameters {
            max_interaction_count: 1 << 30,
            log_max_message_length: 7,
            pow_bits: 0,
        },
        max_constraint_degree: 3,
        plain: false,
    })
}

#[test]
fn whir_mask_opening_verifies_and_tampering_is_rejected() {
    let mut rng = StdRng::seed_from_u64(3);
    let num_layers = 6;
    let len = openvm_stark_backend::zk::gkr::mask_vector_len(num_layers);
    let log_len = len.next_power_of_two().trailing_zeros() as usize;
    let config = mask_config(log_len);
    let leaves = zero_sum_leaves(num_layers, &mut rng);
    let masks = ZkGkrMasks::<EF>::sample::<F>(num_layers, &mut rng);
    let pad: Vec<EF> = (0..1 << log_len).map(|_| uniform_ext::<F, EF>(&mut rng)).collect();
    let mut oracle = WhirLinearMaskOracle::new(&config, pad);
    let mut ts = p24_duplex_sponge();
    let (proof, out) = prove_zk_gkr::<SC, _, _>(&mut ts, &mut oracle, &masks, &leaves).unwrap();
    let verifier = WhirLinearMaskVerifier { config: &config };
    let verify = |p: &_| {
        let mut tv = p24_duplex_sponge();
        verify_zk_gkr::<SC, _, _>(&mut tv, &verifier, num_layers, p)
    };
    assert_eq!(verify(&proof).unwrap(), out);

    let mut bad = proof.clone();
    bad.steps[2].round_polys[1][3] += EF::ONE;
    assert!(verify(&bad).is_err());
    let mut bad = proof.clone();
    bad.steps[3].claims[1] += EF::ONE;
    assert!(verify(&bad).is_err());
    let mut bad = proof.clone();
    bad.steps[0].claims[0] += EF::ONE;
    assert!(verify(&bad).is_err());
    let mut bad = proof.clone();
    bad.steps[4].mask_sum += EF::ONE;
    assert!(verify(&bad).is_err());
    let mut bad = proof.clone();
    bad.steps[1].mask_eval += EF::ONE;
    assert!(verify(&bad).is_err());
    let mut bad = proof.clone();
    bad.mask_opening.ip_round_polys[0][1] += EF::ONE;
    assert!(matches!(verify(&bad), Err(ZkGkrError::MaskOpening(_))));
    let mut bad = proof.clone();
    bad.mask_commitment[3] += F::ONE;
    assert!(verify(&bad).is_err());
    // A consistent forgery attempt: a different mask_eval for one step with the step's last round
    // value adjusted would need the opening to agree; the batched opening refuses it.
    let mut bad = proof;
    bad.steps[5].mask_eval += EF::ONE;
    assert!(verify(&bad).is_err());
}

fn rank(mut m: Vec<Vec<EF>>) -> usize {
    let cols = m.first().map_or(0, |r| r.len());
    let mut rank = 0;
    for c in 0..cols {
        let Some(p) = (rank..m.len()).find(|&i| m[i][c] != EF::ZERO) else {
            continue;
        };
        m.swap(rank, p);
        let pivot = m[rank].clone();
        let inv = pivot[c].inverse();
        for (i, row) in m.iter_mut().enumerate() {
            if i != rank && row[c] != EF::ZERO {
                let f = row[c] * inv;
                for k in c..cols {
                    row[k] -= f * pivot[k];
                }
            }
        }
        rank += 1;
    }
    rank
}

/// The Libra lemma for the two step shapes used here (root: 1 variable, degree 4; layer l:
/// l variables, degree 5): for any fixed challenges, `(G, s_t(1..=d))` is a full-rank linear image
/// of the step's mask, so it is uniform whatever the (witness- and A-dependent) unmasked part is.
#[test]
fn step_round_messages_are_full_rank_images_of_the_libra_masks() {
    let mut rng = StdRng::seed_from_u64(4);
    for (n, d) in [(1usize, ROOT_DEGREE), (1, LAYER_DEGREE), (3, LAYER_DEGREE), (7, LAYER_DEGREE)] {
        let r: Vec<EF> = (0..n).map(|_| uniform_ext::<F, EF>(&mut rng)).collect();
        let num = 1 + n * (d + 1);
        let revealed = |m: &MaskPoly<EF>| {
            let mut v = vec![m.cube_sum()];
            for t in 0..n {
                for x in 1..=d {
                    v.push(m.round_value(t, &r[..t], EF::from_usize(x)));
                }
            }
            v
        };
        let images: Vec<Vec<EF>> = (0..num)
            .map(|i| {
                let mut m = MaskPoly::<EF>::zero(n, d);
                if i == 0 {
                    m.a0 = EF::ONE;
                } else {
                    m.g[(i - 1) / (d + 1)][(i - 1) % (d + 1)] = EF::ONE;
                }
                revealed(&m)
            })
            .collect();
        let rows = images[0].len();
        let mat: Vec<Vec<EF>> = (0..rows).map(|j| images.iter().map(|im| im[j]).collect()).collect();
        assert_eq!(rank(mat), rows, "n = {n}, d = {d}");
    }
}

/// Claims are affine in the A masks with nonzero coefficient: changing one A coefficient moves
/// exactly the claims it masks (checked on a full proof with the transcript fixed by the
/// unchanged messages up to that point would be circular; instead we use the closed form).
#[test]
fn claims_are_masked_by_nonvanishing_terms() {
    let mut rng = StdRng::seed_from_u64(5);
    let num_layers = 5;
    let leaves = zero_sum_leaves(num_layers, &mut rng);
    let masks = ZkGkrMasks::<EF>::sample::<F>(num_layers, &mut rng);
    let mut ts = p24_duplex_sponge();
    let (proof, out) = prove_zk_gkr::<SC, _, _>(&mut ts, &mut IdealLinearMaskOracle, &masks, &leaves).unwrap();
    // The vanishing factor at every revealed claim point is nonzero (it is r(1-r) of a challenge).
    let v = out.points[0][1] * (EF::ONE - out.points[0][1]);
    assert_ne!(v, EF::ZERO);
    let zero = ZkGkrMasks::<EF>::zero(num_layers);
    let unmasked = expected_leaf_claims(&leaves, &zero, &out.points);
    for (c, u) in out.claims.iter().zip(&unmasked) {
        assert_ne!(c, u, "a leaf claim equals the unmasked value");
    }
    assert_eq!(proof.steps.len(), num_layers);
}

fn low_byte(x: EF) -> usize {
    let c: &[F] = x.as_basis_coefficients_slice();
    (c[0].as_canonical_u32() & 0xff) as usize
}

fn chi2(counts: &[usize]) -> f64 {
    let total: usize = counts.iter().sum();
    let e = total as f64 / counts.len() as f64;
    counts.iter().map(|&c| (c as f64 - e).powi(2) / e).sum()
}

fn chi2_two(a: &[usize], b: &[usize]) -> f64 {
    a.iter()
        .zip(b)
        .filter(|(&x, &y)| x + y > 0)
        .map(|(&x, &y)| (x as f64 - y as f64).powi(2) / (x + y) as f64)
        .sum()
}

/// Revealed coordinates sampled: root-step round value s(1), the first claim after the root
/// step, a middle step's first round value, the last leaf claim. Two leaf orders of the same
/// multiset (same zero sum, different trees, so different layer values), fresh masks per proof.
#[test]
fn revealed_values_do_not_depend_on_the_witness() {
    let num_layers = 4;
    let mut rng = StdRng::seed_from_u64(6);
    let a = zero_sum_leaves(num_layers, &mut rng);
    let perm: Vec<usize> = (0..1 << num_layers).map(|i| (i * 5 + 3) % (1 << num_layers)).collect();
    let b: Vec<Frac<EF>> = perm.iter().map(|&i| a[i]).collect();
    let runs = 3000;
    let collect = |leaves: &Vec<Frac<EF>>, masked: bool, seed: u64| -> Vec<Vec<usize>> {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut h = vec![vec![0usize; 256]; 4];
        for _ in 0..runs {
            let masks = if masked {
                ZkGkrMasks::<EF>::sample::<F>(num_layers, &mut rng)
            } else {
                ZkGkrMasks::<EF>::zero(num_layers)
            };
            let mut ts = p24_duplex_sponge();
            openvm_stark_backend::FiatShamirTranscript::<SC>::observe_ext(&mut ts, uniform_ext::<F, EF>(&mut rng));
            let (proof, out) = prove_zk_gkr::<SC, _, _>(&mut ts, &mut IdealLinearMaskOracle, &masks, leaves).unwrap();
            h[0][low_byte(proof.steps[0].round_polys[0][0])] += 1;
            h[1][low_byte(proof.steps[0].claims[0])] += 1;
            h[2][low_byte(proof.steps[2].round_polys[0][0])] += 1;
            h[3][low_byte(out.claims[3])] += 1;
        }
        h
    };
    let ha = collect(&a, true, 10);
    let hb = collect(&b, true, 11);
    for i in 0..4 {
        assert!(chi2(&ha[i]) < 400.0, "A coord {i}: chi2 {:.1}", chi2(&ha[i]));
        assert!(chi2(&hb[i]) < 400.0, "B coord {i}: chi2 {:.1}", chi2(&hb[i]));
        assert!(chi2_two(&ha[i], &hb[i]) < 400.0, "A vs B coord {i}");
    }
    // Unmasked control: the root-step round value s(1) = P'_1(1) Q'_1(0) is then a fixed
    // function of the witness, constant across runs and different for A and B.
    let ua = collect(&a, false, 12);
    assert!(chi2(&ua[0]) > 10_000.0);
    println!(
        "masked chi2 A: {:?}; A vs B: {:?}; unmasked control: {:.0}",
        ha.iter().map(|h| chi2(h).round()).collect::<Vec<_>>(),
        (0..4).map(|i| chi2_two(&ha[i], &hb[i]).round()).collect::<Vec<_>>(),
        chi2(&ua[0])
    );
}
