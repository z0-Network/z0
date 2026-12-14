//! AES-256-GCM AIRs: accept the aes-gcm 0.11.1 ciphertext || tag; refuse a wrong public
//! ciphertext or tag, another key and another plaintext.

use std::panic::{catch_unwind, AssertUnwindSafe};

use aes_gcm::{aead::AeadInPlace, Aes256Gcm, KeyInit, Nonce};
use openvm_stark_backend::p3_field::PrimeCharacteristicRing;
use payment_air::{
    aes_air::{build_gcm_check, build_gcm_check_v, NG_WIDTH},
    engine, prove_raw, F,
};
use rand::{rngs::StdRng, Rng, SeedableRng};

type Case = ([u8; 32], [u8; 12], Vec<u8>, Vec<u8>, Vec<u8>);

fn case(seed: u64, aad_len: usize, pt_len: usize) -> Case {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    rng.fill(&mut key);
    rng.fill(&mut nonce);
    let aad: Vec<u8> = (0..aad_len).map(|_| rng.random()).collect();
    let pt: Vec<u8> = (0..pt_len).map(|_| rng.random()).collect();
    let mut full = b"hdr".to_vec();
    full.extend_from_slice(&aad);
    let mut buf = pt.clone();
    Aes256Gcm::new_from_slice(&key).unwrap().encrypt_in_place(&Nonce::from(nonce), &full, &mut buf).unwrap();
    (key, nonce, aad, pt, buf)
}

fn accepted(cases: &[Case]) -> bool {
    let (airs, traces) = build_gcm_check(cases);
    proves(airs, traces)
}

fn proves(airs: Vec<openvm_stark_backend::AirRef<payment_air::SC>>, traces: Vec<(openvm_stark_backend::p3_matrix::dense::RowMajorMatrix<F>, Vec<F>)>) -> bool {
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

#[test]
fn two_envelopes_prove() {
    // the payment shape: ~1.8 KB AAD, 410-byte note opening
    assert!(accepted(&[case(1, 1786, 418), case(2, 1786, 418)]));
}

#[test]
fn wrong_ciphertext_rejected() {
    let mut c = case(3, 100, 418);
    c.4[200] ^= 1;
    assert!(!accepted(&[c]));
}

#[test]
fn wrong_tag_rejected() {
    let mut c = case(4, 100, 418);
    let n = c.4.len();
    c.4[n - 1] ^= 0x80;
    assert!(!accepted(&[c]));
}

#[test]
fn other_key_rejected() {
    let mut c = case(5, 100, 418);
    c.0[0] ^= 1; // consistent encryption under another key, public ciphertext unchanged
    assert!(!accepted(&[c]));
}

#[test]
fn other_plaintext_rejected() {
    let mut c = case(6, 100, 418);
    c.3[417] ^= 1;
    assert!(!accepted(&[c]));
}

#[test]
#[ignore]
fn debug_refusal_reasons() {
    let run = |label: &str, c: Case| {
        let (airs, traces) = build_gcm_check(&[c]);
        let r = catch_unwind(AssertUnwindSafe(|| payment_air::debug_raw(&engine(20), airs, traces)));
        eprintln!("CASE {label}: {}", if r.is_ok() { "no failure" } else { "refused" });
    };
    let mut c = case(3, 100, 418);
    c.4[200] ^= 1;
    run("WRONG_CT", c);
    let mut c = case(4, 100, 418);
    let n = c.4.len();
    c.4[n - 1] ^= 0x80;
    run("WRONG_TAG", c);
    let mut c = case(5, 100, 418);
    c.0[0] ^= 1;
    run("OTHER_KEY", c);
    let mut c = case(6, 100, 418);
    c.3[417] ^= 1;
    run("OTHER_PT", c);
}

// ---- circuit revision 2: GHASH over four rows ----

fn narrow_accepted(cases: &[Case], edit: impl FnOnce(&mut openvm_stark_backend::p3_matrix::dense::RowMajorMatrix<F>)) -> bool {
    let (airs, mut traces) = build_gcm_check_v(cases, true);
    let k = traces.iter().position(|(t, _)| t.width == NG_WIDTH).expect("the narrow GHASH AIR");
    edit(&mut traces[k].0);
    proves(airs, traces)
}

#[test]
fn narrow_two_envelopes_prove() {
    assert!(narrow_accepted(&[case(1, 1786, 418), case(2, 1786, 418)], |_| {}));
}

#[test]
fn narrow_wrong_ciphertext_tag_key_plaintext_rejected() {
    let mut c = case(3, 100, 418);
    c.4[200] ^= 1;
    assert!(!narrow_accepted(&[c], |_| {}), "ciphertext");
    let mut c = case(4, 100, 418);
    let n = c.4.len();
    c.4[n - 1] ^= 0x80;
    assert!(!narrow_accepted(&[c], |_| {}), "tag");
    let mut c = case(5, 100, 418);
    c.0[0] ^= 1;
    assert!(!narrow_accepted(&[c], |_| {}), "key");
    let mut c = case(6, 100, 418);
    c.3[417] ^= 1;
    assert!(!narrow_accepted(&[c], |_| {}), "plaintext");
}

#[test]
fn narrow_tampered_ghash_cells_rejected() {
    // S, Q, H, X and Y cells of a middle row (the second envelope, first block, row 2)
    for col in [5usize, 128 + 9, 256 + 77, 384 + 100, 544 + 3] {
        let ok = narrow_accepted(&[case(7, 100, 418), case(8, 100, 418)], |t| {
            let w = t.width;
            let rows = t.values.len() / w;
            let at = (rows / 4 + 14) * w + col;
            let v = t.values[at];
            t.values[at] = if col < 128 || col >= 256 { F::ONE - v } else { v + F::ONE };
        });
        assert!(!ok, "cell {col}");
    }
}
