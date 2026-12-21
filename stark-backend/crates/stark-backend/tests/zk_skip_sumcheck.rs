//! z0 fork, ZK milestone 3.3: tests of the masked univariate-skip sumcheck (batch-constraint and
//! stacked-reduction shape) on the PQ inner configuration.
#![cfg(feature = "pq128")]

use openvm_stark_backend::{
    interaction::LogUpSecurityParameters,
    p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32},
    zk::{
        mask_vector::{WhirLinearMaskOracle, WhirLinearMaskVerifier},
        masked_skip_sumcheck::{
            prove_skip_sumcheck, prove_skip_sumcheck_with_oracle, skip_domain, verify_skip_sumcheck,
            verify_skip_sumcheck_with_oracle, SkipMask, SkipSumcheckError,
        },
        masked_sumcheck::uniform_ext,
    },
    SystemParams, WhirConfig, WhirParams, WhirProximityStrategy,
};
use openvm_stark_sdk::config::pq::{p24_duplex_sponge, Ef10, Pq128InnerConfig, PqConfig, F};
use rand::{rngs::StdRng, SeedableRng};

type SC = Pq128InnerConfig;
type EF = Ef10;
const DEG: usize = 3;

/// eq-like weight times (a b - c): degree 3, the shape of a weighted degree-2 constraint.
fn comb(row: &[EF]) -> EF {
    row[0] * (row[1] * row[2] - row[3])
}

fn tables(l: usize, n: usize, rng: &mut StdRng) -> Vec<Vec<EF>> {
    (0..4)
        .map(|_| (0..(1usize << (l + n))).map(|_| uniform_ext::<F, EF>(rng)).collect())
        .collect()
}

fn claim_of(cols: &[Vec<EF>]) -> EF {
    (0..cols[0].len())
        .map(|i| comb(&cols.iter().map(|c| c[i]).collect::<Vec<_>>()))
        .sum()
}

/// Prismalinear value of a table at (r0, r): Lagrange over the skip domain, then MLE.
fn eval_table(t: &[EF], l: usize, n: usize, r0: EF, r: &[EF]) -> EF {
    let dom: Vec<EF> = skip_domain::<F, EF>(l);
    let lag = |i: usize| -> EF {
        let mut num = EF::ONE;
        let mut den = EF::ONE;
        for (j, &w) in dom.iter().enumerate() {
            if j != i {
                num *= r0 - w;
                den *= dom[i] - w;
            }
        }
        num * den.inverse()
    };
    let ls: Vec<EF> = (0..dom.len()).map(lag).collect();
    let mut folded: Vec<EF> = (0..1usize << n)
        .map(|y| (0..dom.len()).map(|i| t[y * dom.len() + i] * ls[i]).sum())
        .collect();
    openvm_stark_backend::poly_common::eval_mle_evals_at_point(&mut folded, r)
}

#[test]
fn honest_proofs_verify_and_claims_are_prismalinear_values() {
    let mut rng = StdRng::seed_from_u64(1);
    for (l, n) in [(1usize, 0usize), (2, 1), (2, 4), (3, 3), (4, 2)] {
        let cols = tables(l, n, &mut rng);
        let claim = claim_of(&cols);
        let mask = SkipMask::<EF>::sample::<F>(l, n, DEG, &mut rng);
        // A secret offset K, as when the incoming claim is masked (GKR leaf claims).
        let k = uniform_ext::<F, EF>(&mut rng);
        let mut ts = p24_duplex_sponge();
        let (proof, r0, r, _, _) = prove_skip_sumcheck::<SC, _>(&mut ts, l, n, DEG, &cols, comb, k, &mask);
        let mut tv = p24_duplex_sponge();
        // The public claim is the masked one: true sum + K.
        let (vr0, vr, _) = verify_skip_sumcheck::<SC, _>(&mut tv, l, n, DEG, 4, &proof, comb, claim + k).unwrap();
        assert_eq!((r0, r.clone()), (vr0, vr));
        for (c, &e) in cols.iter().zip(&proof.column_evals) {
            assert_eq!(eval_table(c, l, n, r0, &r), e, "l = {l}, n = {n}");
        }
        let mut tv = p24_duplex_sponge();
        assert_eq!(
            verify_skip_sumcheck::<SC, _>(&mut tv, l, n, DEG, 4, &proof, comb, claim),
            Err(SkipSumcheckError::UnivariateSum)
        );
    }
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
fn whir_mask_opening_and_tampering() {
    let mut rng = StdRng::seed_from_u64(2);
    let (l, n) = (4usize, 5usize);
    let cols = tables(l, n, &mut rng);
    let claim = claim_of(&cols);
    let mask = SkipMask::<EF>::sample::<F>(l, n, DEG, &mut rng);
    let len = SkipMask::<EF>::len(l, n, DEG);
    let log_len = len.next_power_of_two().trailing_zeros() as usize;
    let config = mask_config(log_len);
    let pad: Vec<EF> = (0..1 << log_len).map(|_| uniform_ext::<F, EF>(&mut rng)).collect();
    let mut oracle = WhirLinearMaskOracle::new(&config, pad);
    let mut ts = p24_duplex_sponge();
    let (com, proof, opening, _, _) =
        prove_skip_sumcheck_with_oracle::<SC, _, _>(&mut ts, &mut oracle, l, n, DEG, &cols, comb, &mask);
    let verifier = WhirLinearMaskVerifier { config: &config };
    let verify = |p: &_, o: &_| {
        let mut tv = p24_duplex_sponge();
        verify_skip_sumcheck_with_oracle::<SC, _, _>(&mut tv, &verifier, &com, o, l, n, DEG, 4, p, comb, claim)
    };
    let _ = verify(&proof, &opening).unwrap();
    let mut bad = proof.clone();
    bad.univariate[7] += EF::ONE;
    assert!(verify(&bad, &opening).is_err());
    let mut bad = proof.clone();
    bad.univariate[0] += EF::ONE; // breaks the domain sum
    assert_eq!(verify(&bad, &opening), Err(SkipSumcheckError::UnivariateSum));
    let mut bad = proof.clone();
    bad.round_polys[2][1] += EF::ONE;
    assert!(verify(&bad, &opening).is_err());
    let mut bad = proof.clone();
    bad.column_evals[1] += EF::ONE;
    assert_eq!(verify(&bad, &opening), Err(SkipSumcheckError::FinalCheck));
    let mut bad = proof.clone();
    bad.mask_eval += EF::ONE;
    assert!(verify(&bad, &opening).is_err());
    let mut bad_open = opening.clone();
    bad_open.column_openings[2] += EF::ONE;
    assert!(matches!(verify(&proof, &bad_open), Err(SkipSumcheckError::MaskOpening(_))));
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

/// Libra lemma for the skip shape: with challenges fixed, the revealed messages (all coefficients
/// of s_0 and every s_t(1..=deg); G is a function of s_0 and the public claim) are a full-rank linear
/// image of the mask, computed through the prover itself with zero columns and unit masks.
#[test]
fn messages_are_a_full_rank_image_of_the_mask() {
    struct Fixed(StdRng);
    impl Clone for Fixed {
        fn clone(&self) -> Self {
            Fixed(StdRng::seed_from_u64(99))
        }
    }
    impl openvm_stark_backend::FiatShamirTranscript<SC> for Fixed {
        fn observe(&mut self, _: F) {}
        fn sample(&mut self) -> F {
            openvm_stark_backend::zk::masked_sumcheck::uniform_ext::<F, F>(&mut self.0)
        }
        fn observe_commit(&mut self, _: [F; 16]) {}
    }
    for (l, n) in [(1usize, 1usize), (2, 2), (3, 3), (4, 2)] {
        let len = SkipMask::<EF>::len(l, n, DEG);
        let zero_cols: Vec<Vec<EF>> = (0..4).map(|_| vec![EF::ZERO; 1 << (l + n)]).collect();
        let revealed = |mask: &SkipMask<EF>| -> Vec<EF> {
            let mut ts = Fixed(StdRng::seed_from_u64(7));
            let (p, ..) = prove_skip_sumcheck::<SC, _>(&mut ts, l, n, DEG, &zero_cols, comb, EF::ZERO, mask);
            let mut v = p.univariate.clone();
            v.extend(p.round_polys.iter().flatten());
            v
        };
        let base = SkipMask::<EF>::zero(l, n, DEG);
        let unit = |i: usize| {
            let mut c = base.coeffs();
            c[i] = EF::ONE;
            let d0 = DEG * ((1 << l) - 1);
            SkipMask {
                a0: c[0],
                g0: c[1..d0 + 2].to_vec(),
                g: c[d0 + 2..].chunks(DEG + 1).map(|ch| ch.to_vec()).collect(),
            }
        };
        let images: Vec<Vec<EF>> = (0..len).map(|i| revealed(&unit(i))).collect();
        let rows = images[0].len();
        let mat: Vec<Vec<EF>> = (0..rows).map(|j| images.iter().map(|im| im[j]).collect()).collect();
        assert_eq!(rank(mat), rows, "l = {l}, n = {n}");
    }
}

fn low_byte(x: EF) -> usize {
    let c: &[F] = x.as_basis_coefficients_slice();
    (c[0].as_canonical_u32() & 0xff) as usize
}

fn chi2(c: &[usize]) -> f64 {
    let t: usize = c.iter().sum();
    let e = t as f64 / c.len() as f64;
    c.iter().map(|&x| (x as f64 - e).powi(2) / e).sum()
}

fn chi2_two(a: &[usize], b: &[usize]) -> f64 {
    a.iter()
        .zip(b)
        .filter(|(&x, &y)| x + y > 0)
        .map(|(&x, &y)| (x as f64 - y as f64).powi(2) / (x + y) as f64)
        .sum()
}

#[test]
fn messages_do_not_depend_on_the_witness() {
    let (l, n) = (2usize, 3usize);
    let mut rng = StdRng::seed_from_u64(5);
    let a = tables(l, n, &mut rng);
    let size = 1usize << (l + n);
    let perm: Vec<usize> = (0..size).map(|i| (i * 11 + 5) % size).collect();
    let b: Vec<Vec<EF>> = a.iter().map(|c| perm.iter().map(|&i| c[i]).collect()).collect();
    assert_eq!(claim_of(&a), claim_of(&b));
    let runs = 3000;
    let collect = |cols: &Vec<Vec<EF>>, masked: bool, seed: u64| {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut h = vec![vec![0usize; 256]; 3];
        for _ in 0..runs {
            let mask = if masked { SkipMask::<EF>::sample::<F>(l, n, DEG, &mut rng) } else { SkipMask::zero(l, n, DEG) };
            let mut ts = p24_duplex_sponge();
            openvm_stark_backend::FiatShamirTranscript::<SC>::observe_ext(&mut ts, uniform_ext::<F, EF>(&mut rng));
            let (p, ..) = prove_skip_sumcheck::<SC, _>(&mut ts, l, n, DEG, cols, comb, EF::ZERO, &mask);
            h[0][low_byte(p.univariate[1])] += 1;
            h[1][low_byte(p.univariate[DEG * 3])] += 1;
            h[2][low_byte(p.round_polys[0][0])] += 1;
        }
        h
    };
    let ha = collect(&a, true, 10);
    let hb = collect(&b, true, 11);
    for i in 0..3 {
        assert!(chi2(&ha[i]) < 400.0 && chi2(&hb[i]) < 400.0, "coord {i} not uniform");
        assert!(chi2_two(&ha[i], &hb[i]) < 400.0, "coord {i} distinguishes witnesses");
    }
    let ua = collect(&a, false, 12);
    assert!(chi2(&ua[0]) > 10_000.0, "unmasked control: s_0 coefficient is witness-determined");
    println!(
        "skip: chi2 A {:?}, A vs B {:?}, unmasked {:.0}",
        ha.iter().map(|h| chi2(h).round()).collect::<Vec<_>>(),
        (0..3).map(|i| chi2_two(&ha[i], &hb[i]).round()).collect::<Vec<_>>(),
        chi2(&ua[0])
    );
}

/// Stacked-reduction shape: eq-like weight times one stacked column (degree 2), many columns
/// batched with powers of lambda, as in the SWIRL stacked opening reduction.
#[test]
fn stacked_reduction_shape_degree_two() {
    let mut rng = StdRng::seed_from_u64(9);
    let (l, n) = (3usize, 4usize);
    let lambda = uniform_ext::<F, EF>(&mut rng);
    let cols: Vec<Vec<EF>> = (0..5)
        .map(|_| (0..(1usize << (l + n))).map(|_| uniform_ext::<F, EF>(&mut rng)).collect())
        .collect();
    let comb2 = move |row: &[EF]| row[0] * (row[1] + lambda * (row[2] + lambda * (row[3] + lambda * row[4])));
    let claim: EF = (0..cols[0].len())
        .map(|i| comb2(&cols.iter().map(|c| c[i]).collect::<Vec<_>>()))
        .sum();
    let mask = SkipMask::<EF>::sample::<F>(l, n, 2, &mut rng);
    let mut ts = p24_duplex_sponge();
    let (proof, r0, r, _, _) = prove_skip_sumcheck::<SC, _>(&mut ts, l, n, 2, &cols, comb2, EF::ZERO, &mask);
    let mut tv = p24_duplex_sponge();
    let (vr0, vr, _) = verify_skip_sumcheck::<SC, _>(&mut tv, l, n, 2, 5, &proof, comb2, claim).unwrap();
    assert_eq!((r0, r), (vr0, vr));
}
