//! ML-KEM-1024 encapsulation AIRs: accept the ml-kem 0.3.3 ciphertext for (ek, m); refuse a
//! wrong public ciphertext, a different witness m, and an ek that fails the modulus check.

use std::panic::{catch_unwind, AssertUnwindSafe};

use ml_kem::{EncapsulationKey1024, TryKeyInit};
use payment_air::{engine, kem_air::build_kem_check, prove_raw};
use rand::{rngs::StdRng, Rng, SeedableRng};
use z0_crypto::RecipientKey;

/// Both base multiplication layouts give the same answer.
fn accepted(cases: &[(Vec<u8>, [u8; 32], Vec<u8>)]) -> bool {
    let plain = accepted_in(cases, false);
    assert_eq!(plain, accepted_in(cases, true), "the row layout disagrees");
    plain
}

fn accepted_in(cases: &[(Vec<u8>, [u8; 32], Vec<u8>)], rows: bool) -> bool {
    let (airs, traces) = build_kem_check(cases, rows);
    match catch_unwind(AssertUnwindSafe(|| prove_raw(&engine(20), airs, traces))) {
        Ok(Ok(_)) => true,
        Ok(Err(e)) => {
            eprintln!("refused: {e}");
            false
        }
        Err(_) => {
            eprintln!("refused: prover panicked");
            false
        }
    }
}

fn case(seed: u64) -> (Vec<u8>, [u8; 32], Vec<u8>) {
    let mut rng = StdRng::seed_from_u64(seed);
    let ek = RecipientKey::generate().unwrap().public_key();
    let mut m = [0u8; 32];
    rng.fill(&mut m);
    let key = EncapsulationKey1024::new_from_slice(&ek).unwrap();
    let (ct, _) = key.encapsulate_deterministic(&m.into());
    (ek, m, ct.as_slice().to_vec())
}

#[test]
fn two_encapsulations_prove() {
    let cases = vec![case(1), case(2)];
    std::fs::create_dir_all("bench/fixtures").unwrap();
    std::fs::write("bench/fixtures/mlkem1024_ek.bin", &cases[0].0).unwrap();
    assert!(accepted(&cases));
}

#[test]
fn wrong_public_ciphertext_rejected() {
    let mut c = case(3);
    c.2[700] ^= 0x10;
    assert!(!accepted(&[c]));
}

#[test]
fn other_witness_rejected() {
    // the prover encapsulates with another m (a consistent computation) for the public ciphertext
    let c = case(4);
    let mut m2 = c.1;
    m2[0] ^= 1;
    assert!(!accepted(&[(c.0, m2, c.2)]));
}

#[test]
fn invalid_ek_rejected() {
    // first 12-bit coefficient = 4095 >= q: FIPS 203 input check fails (ml-kem refuses the key)
    let (mut ek, m, _) = case(5);
    ek[0] = 0xff;
    ek[1] |= 0x0f;
    assert!(EncapsulationKey1024::new_from_slice(&ek).is_err());
    let ct = payment_air::kem::encaps(&ek, &m).unwrap().ct;
    assert!(!accepted(&[(ek, m, ct)]));
}

/// Which bus/AIR refuses each negative case (backend debugger).
#[test]
#[ignore]
fn debug_refusal_reasons() {
    let run = |label: &str, cases: Vec<(Vec<u8>, [u8; 32], Vec<u8>)>| {
        for rows in [false, true] {
            let (airs, traces) = build_kem_check(&cases, rows);
            let r = catch_unwind(AssertUnwindSafe(|| payment_air::debug_raw(&engine(20), airs, traces)));
            eprintln!("CASE {label} rows={rows}: {}", if r.is_ok() { "no failure" } else { "refused" });
        }
    };
    let mut c = case(3);
    c.2[700] ^= 0x10;
    run("WRONG_CT", vec![c]);
    let c = case(4);
    let mut m2 = c.1;
    m2[0] ^= 1;
    run("OTHER_M", vec![(c.0, m2, c.2)]);
    let (mut ek, m, _) = case(5);
    ek[0] = 0xff;
    ek[1] |= 0x0f;
    let ct = payment_air::kem::encaps(&ek, &m).unwrap().ct;
    run("INVALID_EK", vec![(ek, m, ct)]);
}

#[test]
fn three_encapsulations_one_instance_each() {
    // one AIR instance per kind for all outputs; 3 outputs exercise the padding rows (real = 0)
    let cases = vec![case(6), case(7), case(8)];
    assert!(accepted(&cases));
    let mut bad = cases.clone();
    bad[2].2[100] ^= 1;
    assert!(!accepted(&bad));
}
