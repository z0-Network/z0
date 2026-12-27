//! ML-DSA-87 verification AIRs (d2 variant): accept exactly what `verify_d2` (and therefore
//! ml-dsa 0.1.1 via `verify_authorization`) accepts on real signatures; refuse tampered
//! messages, signatures, hints, norms and bindings.

use std::panic::{catch_unwind, AssertUnwindSafe};

use payment_air::{
    engine,
    mldsa::{verify_d2, D2Key, CTILDE_BYTES, L, OMEGA},
    mldsa_air::{build_mldsa_d2, SIGNATURE_CONTEXT},
    prove_raw,
};
use rand::{rngs::StdRng, Rng, SeedableRng};
use z0_crypto::{verify_authorization, AuthorizationKey, Context};

const AUTHORIZATION_DOMAIN: &[u8] = b"z0.crypto.authorization.v1";

fn frame(out: &mut Vec<u8>, f: &[u8]) {
    out.extend_from_slice(&(f.len() as u32).to_be_bytes());
    out.extend_from_slice(f);
}

fn authorization_bytes(ctx: &Context, msg: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    frame(&mut b, AUTHORIZATION_DOMAIN);
    frame(&mut b, &1u16.to_be_bytes());
    frame(&mut b, &ctx.encode());
    frame(&mut b, msg);
    b
}

struct Case {
    key: D2Key,
    pk: Vec<u8>,
    ctx: Context,
    msg: Vec<u8>,
    sig: Vec<u8>,
}

fn case(seed: u64) -> Case {
    let mut rng = StdRng::seed_from_u64(seed);
    let k = AuthorizationKey::generate().unwrap();
    let pk = k.public_key();
    let mut ctx = Context { chain_id: [0; 32], protocol_version: 2, output_tag: [0; 32] };
    rng.fill(&mut ctx.chain_id);
    rng.fill(&mut ctx.output_tag);
    let msg: Vec<u8> = (0..64).map(|_| rng.random()).collect();
    let sig = k.sign(&ctx, &msg).unwrap();
    Case { key: D2Key::from_pk(&pk), pk, ctx, msg, sig }
}

/// Both hint and pointwise layouts give the same answer.
fn run(c: &Case, mprime: &[u8], sig: &[u8], binding: [u8; 64]) -> bool {
    let plain = run_in(c, mprime, sig, binding, false);
    assert_eq!(plain, run_in(c, mprime, sig, binding, true), "the row layout disagrees");
    plain
}

fn run_in(c: &Case, mprime: &[u8], sig: &[u8], binding: [u8; 64], rows: bool) -> bool {
    let (airs, traces) = build_mldsa_d2(&c.key, SIGNATURE_CONTEXT, mprime, sig, binding, rows);
    let eng = engine(20);
    match catch_unwind(AssertUnwindSafe(|| prove_raw(&eng, airs, traces))) {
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
fn valid_signatures_prove() {
    for seed in [1, 2] {
        let c = case(seed);
        let m = authorization_bytes(&c.ctx, &c.msg);
        assert!(verify_authorization(&c.pk, &c.ctx, &c.msg, &c.sig).is_ok());
        assert!(verify_d2(&c.key, SIGNATURE_CONTEXT, &m, &c.sig));
        assert!(run(&c, &m, &c.sig, c.key.binding()), "seed {seed}");
        if seed == 1 {
            // public bench fixture (synthetic dev key; public key, M' and signature only)
            let mut f = c.pk.clone();
            f.extend_from_slice(&c.sig);
            f.extend_from_slice(&(m.len() as u32).to_be_bytes());
            f.extend_from_slice(&m);
            std::fs::create_dir_all("bench/fixtures").unwrap();
            std::fs::write("bench/fixtures/mldsa87_case.bin", f).unwrap();
        }
    }
}

#[test]
fn wrong_message_rejected() {
    let c = case(3);
    let mut m = authorization_bytes(&c.ctx, &c.msg);
    let n = m.len();
    m[n - 1] ^= 1;
    assert!(!verify_d2(&c.key, SIGNATURE_CONTEXT, &m, &c.sig));
    assert!(!run(&c, &m, &c.sig, c.key.binding()));
}

#[test]
fn tampered_z_rejected() {
    let c = case(4);
    let m = authorization_bytes(&c.ctx, &c.msg);
    let mut s = c.sig.clone();
    s[CTILDE_BYTES + 1000] ^= 0x01; // low bit of a z coefficient: norm stays fine
    assert!(!verify_d2(&c.key, SIGNATURE_CONTEXT, &m, &s));
    assert!(!run(&c, &m, &s, c.key.binding()));
}

#[test]
fn norm_violation_rejected() {
    let c = case(5);
    let m = authorization_bytes(&c.ctx, &c.msg);
    let mut s = c.sig.clone();
    // first coefficient raw = 0  =>  z = gamma1, ||z||inf >= gamma1 - beta
    s[CTILDE_BYTES] = 0;
    s[CTILDE_BYTES + 1] = 0;
    s[CTILDE_BYTES + 2] &= 0xf0;
    assert!(!verify_d2(&c.key, SIGNATURE_CONTEXT, &m, &s));
    assert!(!run(&c, &m, &s, c.key.binding()));
}

#[test]
fn unsorted_hint_rejected() {
    // find a polynomial with >= 2 hint positions and swap two of them
    let mut seed = 6;
    loop {
        let c = case(seed);
        let m = authorization_bytes(&c.ctx, &c.msg);
        let y = CTILDE_BYTES + L * 640;
        let mut start = 0usize;
        let mut done = false;
        for i in 0..8 {
            let end = c.sig[y + OMEGA + i] as usize;
            if end >= start + 2 {
                let mut s = c.sig.clone();
                s.swap(y + start, y + start + 1);
                assert!(!verify_d2(&c.key, SIGNATURE_CONTEXT, &m, &s));
                assert!(verify_authorization(&c.pk, &c.ctx, &c.msg, &s).is_err());
                assert!(!run(&c, &m, &s, c.key.binding()));
                done = true;
                break;
            }
            start = end;
        }
        if done {
            break;
        }
        seed += 1;
    }
}

#[test]
fn wrong_binding_rejected() {
    let c = case(7);
    let m = authorization_bytes(&c.ctx, &c.msg);
    let other = D2Key::from_pk(&AuthorizationKey::generate().unwrap().public_key());
    assert!(!run(&c, &m, &c.sig, other.binding()));
}

#[test]
#[ignore]
fn debug_valid() {
    let c = case(1);
    let m = authorization_bytes(&c.ctx, &c.msg);
    for rows in [false, true] {
        let (airs, traces) = build_mldsa_d2(&c.key, SIGNATURE_CONTEXT, &m, &c.sig, c.key.binding(), rows);
        for (i, a) in airs.iter().enumerate() {
            eprintln!("air {i}: {}", a.name());
        }
        payment_air::debug_raw(&engine(20), airs, traces);
    }
}

/// Layout of the debug run below.
const ROWS: bool = true;

/// Which AIR / bus refuses each negative case (the backend debugger's first failure).
#[test]
#[ignore]
fn debug_refusal_reasons() {
    let reason = |c: &Case, m: &[u8], s: &[u8], b: [u8; 64]| -> String {
        let (airs, traces) = build_mldsa_d2(&c.key, SIGNATURE_CONTEXT, m, s, b, ROWS);
        let r = catch_unwind(AssertUnwindSafe(|| payment_air::debug_raw(&engine(20), airs, traces)));
        match r {
            Ok(()) => "no failure".into(),
            Err(e) => e
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|x| x.to_string()))
                .unwrap_or_default(),
        }
    };
    let c = case(3);
    let m = authorization_bytes(&c.ctx, &c.msg);
    let mut m2 = m.clone();
    let n = m2.len();
    m2[n - 1] ^= 1;
    eprintln!("WRONG MESSAGE: {}", reason(&c, &m2, &c.sig, c.key.binding()));
    let mut s = c.sig.clone();
    s[CTILDE_BYTES + 1000] ^= 1;
    eprintln!("TAMPERED Z: {}", reason(&c, &m, &s, c.key.binding()));
    let mut s = c.sig.clone();
    s[CTILDE_BYTES] = 0;
    s[CTILDE_BYTES + 1] = 0;
    s[CTILDE_BYTES + 2] &= 0xf0;
    eprintln!("NORM: {}", reason(&c, &m, &s, c.key.binding()));
    let other = D2Key::from_pk(&AuthorizationKey::generate().unwrap().public_key());
    eprintln!("BINDING: {}", reason(&c, &m, &c.sig, other.binding()));
    let y = CTILDE_BYTES + L * 640;
    let mut start = 0usize;
    for i in 0..8 {
        let end = c.sig[y + OMEGA + i] as usize;
        if end >= start + 2 {
            let mut s = c.sig.clone();
            s.swap(y + start, y + start + 1);
            eprintln!("HINT ORDER: {}", reason(&c, &m, &s, c.key.binding()));
            break;
        }
        start = end;
    }
}
