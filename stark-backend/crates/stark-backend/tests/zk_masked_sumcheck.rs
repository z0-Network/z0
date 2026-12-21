//! z0 fork, ZK milestone 3.1: tests of the masked (Libra-style) sumcheck on the PQ inner
//! configuration (BabyBear^10, Poseidon2-BabyBear-24).
//!
//! * completeness: honest proofs verify, with the ideal mask oracle and with the WHIR-backed one;
//! * soundness smoke tests: tampered round polynomials, claims, column values, mask values and mask
//!   openings are rejected;
//! * zero knowledge of the round messages (exact): the linear map from mask coefficients to the
//!   revealed values `(G, s_t(1..=d) for all t)` has full rank, so for a uniform mask they are
//!   uniform and independent of the witness given `rho != 0` and the challenges;
//! * zero knowledge of the round messages (statistical): two witnesses with the same sum give
//!   indistinguishable first-round messages; an unmasked control is detected.
//!
//! Run with `cargo test --release -p openvm-stark-backend --features pq128,openvm-stark-sdk/pq128
//! --test zk_masked_sumcheck`.
#![cfg(feature = "pq128")]

use openvm_stark_backend::{
    interaction::LogUpSecurityParameters,
    p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32},
    zk::masked_sumcheck::{
        prove_masked_sumcheck, uniform_ext, verify_masked_sumcheck, IdealMaskOracle, MaskPoly,
        MaskedSumcheckError, WhirMaskOracle, WhirMaskVerifier,
    },
    StarkProtocolConfig, SystemParams, WhirConfig, WhirParams, WhirProximityStrategy,
};
use openvm_stark_sdk::config::pq::{p24_duplex_sponge, Ef10, Pq128InnerConfig, Pq128RootConfig, PqConfig, Shake256Transcript, F};
use rand::{rngs::StdRng, SeedableRng};

type SC = Pq128InnerConfig;
type EF = Ef10;
const DEGREE: usize = 3;

/// GKR-layer shape: eq * (p0 q1 + p1 q0 + lambda q0 q1), degree 3.
fn combiner(lambda: EF) -> impl Fn(&[EF]) -> EF + Sync + Copy {
    move |row: &[EF]| row[0] * (row[1] * row[4] + row[3] * row[2] + lambda * (row[2] * row[4]))
}

fn random_cols(n: usize, rng: &mut StdRng) -> Vec<Vec<EF>> {
    (0..5)
        .map(|_| (0..1 << n).map(|_| uniform_ext::<F, EF>(rng)).collect())
        .collect()
}

fn claim_of(cols: &[Vec<EF>], c: impl Fn(&[EF]) -> EF) -> EF {
    (0..cols[0].len())
        .map(|y| c(&cols.iter().map(|col| col[y]).collect::<Vec<_>>()))
        .sum()
}

fn mask_config(log_len: usize) -> SC {
    mask_config_for::<SC>(log_len)
}

fn mask_config_for<C: PqConfig>(log_len: usize) -> C {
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
    C::from_params(SystemParams {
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
fn honest_proof_verifies_ideal_oracle() {
    let mut rng = StdRng::seed_from_u64(1);
    for n in [1usize, 2, 5, 8] {
        let cols = random_cols(n, &mut rng);
        let lambda = uniform_ext::<F, EF>(&mut rng);
        let c = combiner(lambda);
        let claim = claim_of(&cols, c);
        let mask = MaskPoly::<EF>::sample::<F>(n, DEGREE, &mut rng);
        let mut ts = p24_duplex_sponge();
        let (proof, r) = prove_masked_sumcheck::<SC, _, _>(&mut ts, &mut IdealMaskOracle, &mask, cols.clone(), DEGREE, c, claim);
        let mut tv = p24_duplex_sponge();
        let (rv, evals) = verify_masked_sumcheck::<SC, _, _>(&mut tv, &IdealMaskOracle, &proof, n, 5, DEGREE, c, claim).unwrap();
        assert_eq!(r, rv);
        // The column claims are the true MLE values at r.
        for (col, e) in cols.iter().zip(&evals) {
            let mut v = col.clone();
            assert_eq!(openvm_stark_backend::poly_common::eval_mle_evals_at_point(&mut v, &r), *e);
        }
        // A wrong claim is rejected.
        let mut tv = p24_duplex_sponge();
        assert!(verify_masked_sumcheck::<SC, _, _>(&mut tv, &IdealMaskOracle, &proof, n, 5, DEGREE, c, claim + EF::ONE).is_err());
    }
}

#[test]
fn honest_proof_verifies_whir_mask_oracle_and_tampering_is_rejected() {
    let mut rng = StdRng::seed_from_u64(2);
    let n = 8;
    let log_len = 6; // 1 + 8 * 4 = 33 coefficients, padded to 64
    let config = mask_config(log_len);
    let cols = random_cols(n, &mut rng);
    let lambda = uniform_ext::<F, EF>(&mut rng);
    let c = combiner(lambda);
    let claim = claim_of(&cols, c);
    let mask = MaskPoly::<EF>::sample::<F>(n, DEGREE, &mut rng);
    let pad: Vec<EF> = (0..64).map(|_| uniform_ext::<F, EF>(&mut rng)).collect();
    let mut oracle = WhirMaskOracle::new(&config, pad);
    let mut ts = p24_duplex_sponge();
    let (proof, _r) = prove_masked_sumcheck::<SC, _, _>(&mut ts, &mut oracle, &mask, cols, DEGREE, c, claim);
    let verifier = WhirMaskVerifier { config: &config };
    let verify = |p: &_| {
        let mut tv = p24_duplex_sponge();
        verify_masked_sumcheck::<SC, _, _>(&mut tv, &verifier, p, n, 5, DEGREE, c, claim)
    };
    verify(&proof).expect("honest proof verifies");

    let mut bad = proof.clone();
    bad.round_polys[3][1] += EF::ONE;
    assert!(verify(&bad).is_err());
    let mut bad = proof.clone();
    bad.column_evals[2] += EF::ONE;
    assert_eq!(verify(&bad), Err(MaskedSumcheckError::FinalCheck));
    let mut bad = proof.clone();
    bad.mask_eval += EF::ONE;
    assert!(verify(&bad).is_err());
    let mut bad = proof.clone();
    bad.mask_sum += EF::ONE;
    assert!(verify(&bad).is_err());
    let mut bad = proof.clone();
    bad.mask_opening.ip_round_polys[1][0] += EF::ONE;
    assert!(matches!(verify(&bad), Err(MaskedSumcheckError::MaskOpening(_))));
    let mut bad = proof.clone();
    bad.mask_opening.column_openings[0] += EF::ONE;
    assert!(matches!(verify(&bad), Err(MaskedSumcheckError::MaskOpening(_))));
    let mut bad = proof.clone();
    bad.mask_commitment[0] += F::ONE;
    assert!(verify(&bad).is_err());
}

/// Rank of a matrix over EF (Gaussian elimination).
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

/// Exact check of the masking lemma for the implemented shape: for fixed challenges, the revealed
/// values (G and every s_t(x), x = 1..=d) are an injective-rank affine image of the mask, so a
/// uniform mask makes them uniform whatever the witness.
#[test]
fn mask_to_round_messages_map_has_full_rank() {
    let mut rng = StdRng::seed_from_u64(3);
    for n in [1usize, 3, 6, 10] {
        let r: Vec<EF> = (0..n).map(|_| uniform_ext::<F, EF>(&mut rng)).collect();
        let num = 1 + n * (DEGREE + 1);
        // Revealed functional of a mask (the rho factor is a nonzero scalar and does not change rank).
        let revealed = |mask: &MaskPoly<EF>| -> Vec<EF> {
            let mut v = vec![mask.cube_sum()];
            for t in 0..n {
                for x in 1..=DEGREE {
                    v.push(mask.round_value(t, &r[..t], EF::from_usize(x)));
                }
            }
            v
        };
        // Columns of the linear map: images of the unit masks.
        let unit = |i: usize| {
            let mut m = MaskPoly::<EF>::zero(n, DEGREE);
            if i == 0 {
                m.a0 = EF::ONE;
            } else {
                m.g[(i - 1) / (DEGREE + 1)][(i - 1) % (DEGREE + 1)] = EF::ONE;
            }
            m
        };
        let images: Vec<Vec<EF>> = (0..num).map(|i| revealed(&unit(i))).collect();
        // rows = revealed coordinates, columns = mask coefficients
        let rows = images[0].len();
        let mat: Vec<Vec<EF>> = (0..rows).map(|j| images.iter().map(|im| im[j]).collect()).collect();
        assert_eq!(rows, 1 + n * DEGREE);
        assert_eq!(rank(mat), rows, "n = {n}: revealed round values are not all masked");
    }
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

fn chi2_two_sample(a: &[usize], b: &[usize]) -> f64 {
    a.iter()
        .zip(b)
        .filter(|(&x, &y)| x + y > 0)
        .map(|(&x, &y)| (x as f64 - y as f64).powi(2) / (x + y) as f64)
        .sum()
}

/// First-round messages for two witnesses with the same sum (B = A with the hypercube rows
/// permuted), over many proofs with fresh masks. Masked: uniform and indistinguishable. Unmasked
/// control: detected. Thresholds: chi-square with 255 degrees of freedom; 400 is beyond the 1e-6
/// tail (~ 375), so a false alarm is not expected.
#[test]
fn round_messages_do_not_depend_on_the_witness() {
    let n = 4;
    let mut rng = StdRng::seed_from_u64(4);
    let cols_a = random_cols(n, &mut rng);
    let perm: Vec<usize> = (0..1 << n).map(|y| (y * 7 + 3) % (1 << n)).collect();
    let cols_b: Vec<Vec<EF>> = cols_a.iter().map(|c| perm.iter().map(|&y| c[y]).collect()).collect();
    let lambda = uniform_ext::<F, EF>(&mut rng);
    let c = combiner(lambda);
    let claim = claim_of(&cols_a, c);
    assert_eq!(claim, claim_of(&cols_b, c));

    let runs = 3000;
    let collect = |cols: &Vec<Vec<EF>>, masked: bool, seed: u64| -> (Vec<usize>, Vec<usize>) {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut first = vec![0usize; 256];
        let mut last = vec![0usize; 256];
        for _ in 0..runs {
            let mask = if masked {
                MaskPoly::<EF>::sample::<F>(n, DEGREE, &mut rng)
            } else {
                MaskPoly::<EF>::zero(n, DEGREE)
            };
            let mut ts = p24_duplex_sponge();
            // Fresh transcript prefix per run so challenges vary in the unmasked control too.
            openvm_stark_backend::FiatShamirTranscript::<SC>::observe_ext(&mut ts, uniform_ext::<F, EF>(&mut rng));
            let (proof, _) = prove_masked_sumcheck::<SC, _, _>(&mut ts, &mut IdealMaskOracle, &mask, cols.clone(), DEGREE, c, claim);
            first[low_byte(proof.round_polys[0][0])] += 1;
            last[low_byte(proof.round_polys[n - 1][1])] += 1;
        }
        (first, last)
    };
    let (a1, a2) = collect(&cols_a, true, 10);
    let (b1, b2) = collect(&cols_b, true, 11);
    for (name, h) in [("A first", &a1), ("A last", &a2), ("B first", &b1), ("B last", &b2)] {
        let x = chi2(h);
        assert!(x < 400.0, "{name}: masked round message not uniform (chi2 {x:.1})");
    }
    let x = chi2_two_sample(&a1, &b1);
    assert!(x < 400.0, "masked first-round messages distinguish witnesses (chi2 {x:.1})");

    // Unmasked control: with the challenges varying, the first round message does not depend on
    // the challenges at all (s_0 is a function of the witness only), so it is a constant per
    // witness and differs between A and B: the test detects it.
    let (ua, _) = collect(&cols_a, false, 12);
    let (ub, _) = collect(&cols_b, false, 13);
    assert!(chi2(&ua) > 10_000.0, "control: unmasked message should be constant");
    let _ = ub;
    println!(
        "masked chi2: A {:.1}/{:.1}, B {:.1}/{:.1}, A vs B {:.1}; unmasked A {:.0}",
        chi2(&a1),
        chi2(&a2),
        chi2(&b1),
        chi2(&b2),
        chi2_two_sample(&a1, &b1),
        chi2(&ua)
    );
}

#[test]
fn mask_values_are_consistent() {
    let mut rng = StdRng::seed_from_u64(5);
    let n = 5;
    let mask = MaskPoly::<EF>::sample::<F>(n, DEGREE, &mut rng);
    // cube_sum equals brute force; round_value at t = 0 sums to cube_sum at x in {0, 1}.
    let brute: EF = (0..1usize << n)
        .map(|y| mask.eval(&(0..n).map(|j| EF::from_bool(y >> j & 1 == 1)).collect::<Vec<_>>()))
        .sum();
    assert_eq!(brute, mask.cube_sum());
    assert_eq!(mask.round_value(0, &[], EF::ZERO) + mask.round_value(0, &[], EF::ONE), brute);
    let r: Vec<EF> = (0..n).map(|_| uniform_ext::<F, EF>(&mut rng)).collect();
    let w = MaskPoly::<EF>::eval_weights(n, DEGREE, &r);
    let ip: EF = mask.coeffs().iter().zip(&w).map(|(&a, &b)| a * b).sum();
    assert_eq!(ip, mask.eval(&r));
    let _: fn(&SC) -> &SystemParams = |s| s.params();
}

/// The same component on the root configuration (SHA3-512 Merkle, SHAKE256 transcript).
#[test]
fn honest_proof_verifies_on_root_config() {
    type R = Pq128RootConfig;
    let mut rng = StdRng::seed_from_u64(6);
    let n = 6;
    let config: R = mask_config_for::<R>(5); // 1 + 6 * 4 = 25 coefficients, padded to 32
    let cols = random_cols(n, &mut rng);
    let lambda = uniform_ext::<F, EF>(&mut rng);
    let c = combiner(lambda);
    let claim = claim_of(&cols, c);
    let mask = MaskPoly::<EF>::sample::<F>(n, DEGREE, &mut rng);
    let pad: Vec<EF> = (0..32).map(|_| uniform_ext::<F, EF>(&mut rng)).collect();
    let mut oracle = WhirMaskOracle::new(&config, pad);
    let mut ts = Shake256Transcript::new();
    let (proof, _) = prove_masked_sumcheck::<R, _, _>(&mut ts, &mut oracle, &mask, cols, DEGREE, c, claim);
    let verifier = WhirMaskVerifier { config: &config };
    let mut tv = Shake256Transcript::new();
    verify_masked_sumcheck::<R, _, _>(&mut tv, &verifier, &proof, n, 5, DEGREE, c, claim).unwrap();
    let mut bad = proof.clone();
    bad.round_polys[0][2] += EF::ONE;
    let mut tv = Shake256Transcript::new();
    assert!(verify_masked_sumcheck::<R, _, _>(&mut tv, &verifier, &bad, n, 5, DEGREE, c, claim).is_err());
}
