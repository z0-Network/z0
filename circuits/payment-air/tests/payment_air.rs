//! Full `n_in -> n_out` payments as ONE proof, decided differentially against
//! `check_transport_payment` (z0-relation, the specification): for every case the proof (prover +
//! PaymentVerifier with the expected statement and context) accepts iff the oracle accepts.
//!
//! v1 key mode: the oracle is `evaluate_transport_payment` on the same bytes. d2 key mode (v3 notes,
//! which the kernel cannot decide): the oracle is `evaluate_transport_payment` on the v1 twin
//! of the payment (same keys, amounts and randomness, the same mutation applied).
//!
//! The large shapes (8 -> 8) run on the Windows/GPU side (`z0-gpu-bench diff`), same cases.

#[path = "common/fixture.rs"]
mod fixture;
#[path = "common/cases.rs"]
mod cases;

use cases::{differential, mutations, twin_differential, twin_differential_in};
use fixture::{build, build_m, build_v, encode, make, Keys, Opts, PARENT};
use payment_air::{
    checks::{opening, record},
    engine,
    payment::{build_payment, build_payment_m, build_payment_v, parse_transport_input, KeyMode, TransportFields, PaymentVerifier, DEV_MATURITY, MAINNET_MATURITY},
    prove_raw,
};
use z0_relation::TransportContext;
use z0_relation::{evaluate_transport_payment, evaluate_transport_payment_with};

#[test]
fn full_payment_differential() {
    let fx = make(1, false, true, 3);
    let built = build_payment(&fx.fields, &fx.fields.context, KeyMode::V1).expect("setup build");
    let v = PaymentVerifier::new(engine(20), &built);
    std::fs::write(fixture("payment_v1.bin"), encode(&fx.fields)).unwrap();

    assert!(differential(&v, "valid (reward origin at exact maturity)", &fx.fields, &fx.fields.context, KeyMode::V1));
    let fx2 = make(2, false, false, 0);
    assert!(differential(&v, "valid (ordinary origin, zero fee)", &fx2.fields, &fx2.fields.context, KeyMode::V1));
    for (label, f, c) in mutations(&fx.fields) {
        assert!(!differential(&v, &label, &f, &c, KeyMode::V1), "{label} must be refused");
    }
}

#[test]
fn v1_two_to_two_differential() {
    let keys = Keys::generate(2, 2);
    let o = Opts { reward: true, fee: 5, multi_asset: false, skew: 0 };
    let fx = build(&keys, 11, false, o);
    let built = build_payment(&fx.fields, &fx.fields.context, KeyMode::V1).expect("2 -> 2 build");
    let v = PaymentVerifier::new(engine(20), &built);
    assert!(differential(&v, "2->2 valid", &fx.fields, &fx.fields.context, KeyMode::V1));
    let ma = build(&keys, 12, false, Opts { multi_asset: true, ..o });
    assert!(differential(&v, "2->2 valid, two assets", &ma.fields, &ma.fields.context, KeyMode::V1));
    let sk = build(&keys, 13, false, Opts { skew: 1, ..o });
    assert!(!differential(&v, "2->2 outputs exceed inputs by 1", &sk.fields, &sk.fields.context, KeyMode::V1));
    for (label, f, c) in mutations(&fx.fields).into_iter().filter(|(l, _, _)| l.contains("input 1") || l.contains("output 1") || l.contains("swap")) {
        assert!(!differential(&v, &label, &f, &c, KeyMode::V1), "{label} must be refused");
    }
}

#[test]
fn d2_shapes_twin_differential() {
    d2_twins(KeyMode::D2);
}

/// The same cases under circuit revision 2 (narrow AIRs): the accept set is unchanged.
#[test]
fn d2n_shapes_twin_differential() {
    d2_twins(KeyMode::D2N);
}

fn d2_twins(mode: KeyMode) {
    let twin_differential = |v: &PaymentVerifier, label: &str, a: &TransportFields, b: &TransportFields, e: &dyn Fn(&mut TransportFields, &mut TransportContext)| {
        twin_differential_in(mode, v, label, a, b, e)
    };
    for (n_in, n_out) in [(1, 1), (2, 2), (1, 3)] {
        let keys = Keys::generate(n_in, n_out);
        let o = Opts { reward: true, fee: 2, multi_asset: false, skew: 0 };
        let (t1, t2) = (build(&keys, 21, false, o), build(&keys, 21, true, o));
        let built = build_payment(&t2.fields, &t2.fields.context, mode).expect("d2 build");
        let v = PaymentVerifier::new(engine(20), &built);
        assert!(twin_differential(&v, &format!("d2 {n_in}->{n_out} valid"), &t1.fields, &t2.fields, &|_, _| {}));
        assert!(evaluate_transport_payment(&encode(&t2.fields), &t2.fields.context).is_err(), "the v1 kernel refuses v3 notes");
        let sk = Opts { skew: 1, ..o };
        let (s1, s2) = (build(&keys, 22, false, sk), build(&keys, 22, true, sk));
        assert!(!twin_differential(&v, &format!("d2 {n_in}->{n_out} conservation"), &s1.fields, &s2.fields, &|_, _| {}));
        let last = n_in - 1;
        assert!(!twin_differential(&v, &format!("d2 {n_in}->{n_out} input {last} signature"), &t1.fields, &t2.fields, &|f, _| {
            f.inputs[last].sig[2000] ^= 1
        }));
        assert!(!twin_differential(&v, &format!("d2 {n_in}->{n_out} input {last} origin sibling"), &t1.fields, &t2.fields, &|f, _| {
            f.inputs[last].origin_siblings[3][5] ^= 1
        }));
        let lo = n_out - 1;
        assert!(!twin_differential(&v, &format!("d2 {n_in}->{n_out} output {lo} encryption randomness"), &t1.fields, &t2.fields, &|f, _| {
            f.outputs[lo].m[7] ^= 1
        }));
    }
}

#[test]
fn proof_bound_to_statement_and_context() {
    // At the payment level, a valid proof of payment A is refused for statement B or for
    // another context.
    let a = make(3, false, false, 3);
    let b = make(4, false, false, 3);
    let built = build_payment(&a.fields, &a.fields.context, KeyMode::V1).unwrap();
    let v = PaymentVerifier::new(engine(20), &built);
    let proof = prove_raw(&engine(20), built.airs, built.traces).expect("proof of A");
    assert!(v.verify(&proof, &a.fields.statement, &a.fields.context).is_ok());
    assert!(v.verify(&proof, &b.fields.statement, &b.fields.context).is_err());
    let mut ctx = a.fields.context.clone();
    ctx.parent_height += 1;
    assert!(v.verify(&proof, &a.fields.statement, &ctx).is_err());
}

/// A 1x2 payment under circuit revision 2 proves and verifies; a proof of the d2 circuit is
/// refused by the revision 2 verifier and the reverse, in memory and on the wire, where each
/// suite also refuses the other suite's byte form of its own proof.
#[test]
fn d2n_payment_proves() {
    let fx = make(5, true, false, 3);
    let built = build_payment(&fx.fields, &fx.fields.context, KeyMode::D2N).expect("d2n build");
    let v = PaymentVerifier::new(engine(20), &built);
    let proof = prove_raw(&engine(20), built.airs, built.traces).expect("d2n payment proof");
    assert!(v.verify(&proof, &fx.fields.statement, &fx.fields.context).is_ok());
    let old = build_payment(&fx.fields, &fx.fields.context, KeyMode::D2).expect("d2 build");
    let v_old = PaymentVerifier::new(engine(20), &old);
    assert!(v_old.verify(&proof, &fx.fields.statement, &fx.fields.context).is_err());
    let proof_old = prove_raw(&engine(20), old.airs, old.traces).expect("d2 payment proof");
    assert!(v.verify(&proof_old, &fx.fields.statement, &fx.fields.context).is_err());

    let (st, ctx) = (&fx.fields.statement, &fx.fields.context);
    let bytes = v.encode(&proof).unwrap();
    let bytes_old = v_old.encode(&proof_old).unwrap();
    assert!(v.verify_bytes(&bytes, st, ctx).is_ok());
    assert!(v_old.verify_bytes(&bytes_old, st, ctx).is_ok());
    assert!(v.verify_bytes(&bytes_old, st, ctx).is_err(), "launch proof under D2N");
    assert!(v_old.verify_bytes(&bytes, st, ctx).is_err(), "D2N proof under the launch suite");
    #[cfg(feature = "pqzk")]
    {
        use payment_air::wire::{self, Encoding};
        let other = |p: &PaymentVerifier, proof: &openvm_stark_backend::proof::Proof<payment_air::SC>, enc: Encoding| {
            wire::encode(&p.inner.engine, &p.inner.vk, proof, p.inner.prep.as_ref(), enc).unwrap()
        };
        assert!(v.verify_bytes(&other(&v, &proof, Encoding::Pruned), st, ctx).is_err());
        assert!(v_old.verify_bytes(&other(&v_old, &proof_old, Encoding::Dense), st, ctx).is_err());
    }
}

#[test]
fn d2_payment_proves() {
    // v3 note (d2 owner binding): only the d2 circuit; the v1 kernel refuses it (owner key mismatch).
    let fx = make(5, true, false, 3);
    std::fs::write(fixture("payment_d2.bin"), encode(&fx.fields)).unwrap();
    let built = build_payment(&fx.fields, &fx.fields.context, KeyMode::D2).expect("d2 build");
    let v = PaymentVerifier::new(engine(20), &built);
    let proof = prove_raw(&engine(20), built.airs, built.traces).expect("d2 payment proof");
    assert!(v.verify(&proof, &fx.fields.statement, &fx.fields.context).is_ok());
    assert!(evaluate_transport_payment(&encode(&fx.fields), &fx.fields.context).is_err());
}

#[test]
#[ignore]
fn debug_valid_payment() {
    // backend debugger over every constraint and bus: 1 -> 2 in both modes, d2 2 -> 2 and 3 -> 2
    let shapes: [(usize, usize, KeyMode); 4] = [(1, 2, KeyMode::V1), (1, 2, KeyMode::D2), (2, 2, KeyMode::D2), (3, 2, KeyMode::V1)];
    for (n_in, n_out, mode) in shapes {
        let keys = Keys::generate(n_in, n_out);
        let fx = build(&keys, 1, mode == KeyMode::D2, Opts { reward: true, fee: 3, multi_asset: n_in >= 2, skew: 0 });
        let built = build_payment(&fx.fields, &fx.fields.context, mode).expect("build");
        let names: Vec<String> = built.airs.iter().map(|a| a.name()).collect();
        eprintln!("{mode:?} {n_in}->{n_out}: {} AIRs: {names:?}", names.len());
        payment_air::debug_raw(&engine(20), built.airs, built.traces);
        eprintln!("{mode:?} {n_in}->{n_out}: debug OK");
    }
}

/// The circuit decision under a suite of reward maturity `m` (witness generation, prove, verify).
fn accepts_m(v: &PaymentVerifier, f: &TransportFields, ctx: &TransportContext, m: u64) -> Result<(), String> {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    let built = catch_unwind(AssertUnwindSafe(|| build_payment_m(f, ctx, KeyMode::V1, m))).map_err(|_| "witness panicked".to_string())??;
    let proof = match catch_unwind(AssertUnwindSafe(|| prove_raw(&engine(20), built.airs, built.traces))) {
        Ok(Ok(p)) => p,
        Ok(Err(e)) => return Err(format!("{e}")),
        Err(_) => return Err("prover panicked".into()),
    };
    v.verify(&proof, &f.statement, ctx).map_err(|e| format!("{e:?}"))
}

/// Circuit (suite maturity `m`) against the kernel with the same maturity; returns the agreed decision.
fn differential_m(v: &PaymentVerifier, label: &str, f: &TransportFields, ctx: &TransportContext, m: u64) -> bool {
    let oracle = evaluate_transport_payment_with(&encode(f), ctx, m);
    let circuit = accepts_m(v, f, ctx, m);
    eprintln!("CASE maturity {m}: {label}: oracle {:?} | circuit {:?}", oracle.as_ref().map(|_| "accept"), circuit.as_ref().map(|_| "accept"));
    assert_eq!(oracle.is_ok(), circuit.is_ok(), "maturity {m}, {label}: oracle and circuit disagree");
    oracle.is_ok()
}

#[test]
fn maturity_is_a_suite_parameter() {
    // DESIGN 18.9: the maturity (10,080) and the mainnet maturity (20,160), each decided
    // against the kernel with the same maturity (`evaluate_transport_payment_with`). Reward origin
    // exactly at maturity; one block short; each suite's proof under the other suite's verifier;
    // a reward 10,080 blocks old under both.
    let keys = Keys::generate(1, 2);
    let o = Opts { reward: true, fee: 1, multi_asset: false, skew: 0 };
    let mut suites = vec![];
    for m in [DEV_MATURITY, MAINNET_MATURITY] {
        let parent = PARENT + (m - DEV_MATURITY);
        let fx = build_m(&keys, 31, false, o, m, parent);
        let built = build_payment_m(&fx.fields, &fx.fields.context, KeyMode::V1, m).expect("build");
        let v = PaymentVerifier::new(engine(20), &built);
        assert_eq!(v.maturity, m);
        let proof = prove_raw(&engine(20), built.airs, built.traces).expect("proof");
        assert!(v.verify(&proof, &fx.fields.statement, &fx.fields.context).is_ok(), "{m}: valid proof");
        assert!(evaluate_transport_payment_with(&encode(&fx.fields), &fx.fields.context, m).is_ok(), "{m}: kernel at maturity");
        let mut short = fx.fields.clone();
        short.context.parent_height -= 1;
        let ctx = short.context.clone();
        assert!(!differential_m(&v, "reward one block short of maturity", &short, &ctx, m));
        suites.push((m, v, proof, fx.fields));
    }
    for (m, _, proof, f) in &suites {
        for (m2, v2, _, _) in &suites {
            if m != m2 {
                let r = v2.verify(proof, &f.statement, &f.context);
                eprintln!("CASE proof of maturity {m} under the {m2} verifier: {:?}", r.as_ref().map(|_| "accept"));
                assert!(r.is_err(), "a proof of one maturity must not verify under the other");
            }
        }
    }
    // a reward exactly 10,080 blocks old at the mainnet fixture's parent height
    let parent = PARENT + (MAINNET_MATURITY - DEV_MATURITY);
    let young = build_m(&keys, 32, false, o, DEV_MATURITY, parent);
    let (dev_net, main) = (&suites[0].1, &suites[1].1);
    assert!(!differential_m(main, "reward of age 10,080", &young.fields, &young.fields.context, MAINNET_MATURITY));
    assert!(differential_m(dev_net, "reward of age 10,080", &young.fields, &young.fields.context, DEV_MATURITY));
    // the plain kernel is the one
    assert!(evaluate_transport_payment(&encode(&young.fields), &young.fields.context).is_ok());
}

#[test]
fn note_version_3_differential() {
    // DESIGN 19: note version 3 (418-byte openings whose last field is the subaddress tag). In the
    // v1 key mode the kernel decides the same bytes; the d2 key mode is decided on the v1 twin.
    let keys = Keys::generate(1, 2);
    let o = Opts { reward: true, fee: 3, multi_asset: false, skew: 0 };
    let fx = build_v(&keys, 71, false, o, DEV_MATURITY, PARENT, 3);
    assert_eq!(fx.fields.note_version(), Some(3));
    assert_eq!((fx.fields.inputs[0].opening.len(), fx.fields.outputs[0].opening.len()), (418, 418));
    let built = build_payment(&fx.fields, &fx.fields.context, KeyMode::V1).expect("version 3 build");
    assert_eq!(built.note_version, 3);
    let v = PaymentVerifier::new(engine(20), &built);
    let proof = prove_raw(&engine(20), built.airs, built.traces).expect("version 3 proof");
    assert!(v.verify(&proof, &fx.fields.statement, &fx.fields.context).is_ok());
    assert!(evaluate_transport_payment(&encode(&fx.fields), &fx.fields.context).is_ok(), "the kernel accepts the same bytes");

    // the same payment with version 2 notes: no verifier takes the other version, no program
    // takes the other version's openings, and one input does not mix the two
    let fx2 = build_v(&keys, 71, false, o, DEV_MATURITY, PARENT, 2);
    assert_eq!(fx2.fields.inputs[0].opening, build(&keys, 71, false, o).fields.inputs[0].opening, "version 2 is the fixture of build");
    let built2 = build_payment(&fx2.fields, &fx2.fields.context, KeyMode::V1).expect("version 2 build");
    assert_eq!(built2.note_version, 2);
    let v2 = PaymentVerifier::new(engine(20), &built2);
    assert!(v2.verify(&proof, &fx.fields.statement, &fx.fields.context).is_err());
    assert!(v.verify(&proof, &fx2.fields.statement, &fx2.fields.context).is_err());
    assert!(build_payment_v(&fx2.fields, &fx2.fields.context, KeyMode::V1, DEV_MATURITY, 3).is_err());
    assert!(build_payment_v(&fx.fields, &fx.fields.context, KeyMode::V1, DEV_MATURITY, 2).is_err());
    let mut mixed = fx.fields.clone();
    mixed.outputs[1].opening = fx2.fields.outputs[1].opening.clone();
    assert!(parse_transport_input(&encode(&mixed)).is_none());
    assert!(evaluate_transport_payment(&encode(&mixed), &mixed.context).is_err());

    assert!(differential(&v, "version 3 valid (reward origin at exact maturity)", &fx.fields, &fx.fields.context, KeyMode::V1));
    let plain = build_v(&keys, 72, false, Opts { reward: false, fee: 0, ..o }, DEV_MATURITY, PARENT, 3);
    assert!(differential(&v, "version 3 valid (ordinary origin, zero fee)", &plain.fields, &plain.fields.context, KeyMode::V1));
    let skew = build_v(&keys, 73, false, Opts { skew: 1, ..o }, DEV_MATURITY, PARENT, 3);
    assert!(!differential(&v, "version 3: outputs exceed inputs by 1", &skew.fields, &skew.fields.context, KeyMode::V1));

    // the tag is free (input 0 and output 0 carry one, output 1 the zero tag) and bound: another
    // tag is another note. The new constants are checked.
    type Edit = Box<dyn Fn(&mut TransportFields)>;
    let edits: Vec<(&str, Edit)> = vec![
        ("input 0 tag", Box::new(|f: &mut TransportFields| f.inputs[0].opening[opening::TAG] ^= 1)),
        ("output 0 tag", Box::new(|f: &mut TransportFields| f.outputs[0].opening[opening::TAG + 3] ^= 1)),
        ("output 1 tag frame length", Box::new(|f: &mut TransportFields| f.outputs[1].opening[opening::LEN + 3] = 3)),
        ("input 0 opening version field", Box::new(|f: &mut TransportFields| f.inputs[0].opening[4 + 27 + 4 + 1] = 2)),
        ("output 0 opening domain", Box::new(|f: &mut TransportFields| f.outputs[0].opening[4 + 26] = b'2')),
        ("input 0 origin record note version", Box::new(|f: &mut TransportFields| f.inputs[0].record[record::NOTE_VERSION + 1] = 2)),
    ];
    for (label, edit) in edits {
        let mut f = fx.fields.clone();
        edit(&mut f);
        let ctx = f.context.clone();
        assert!(!differential(&v, &format!("version 3: {label}"), &f, &ctx, KeyMode::V1), "{label} must be refused");
    }

    // d2 key mode
    let d = build_v(&keys, 71, true, o, DEV_MATURITY, PARENT, 3);
    let built = build_payment(&d.fields, &d.fields.context, KeyMode::D2).expect("version 3 d2 build");
    let vd = PaymentVerifier::new(engine(20), &built);
    assert!(twin_differential(&vd, "version 3 d2 valid", &fx.fields, &d.fields, |_, _| {}));
    assert!(!twin_differential(&vd, "version 3 d2 output 0 tag", &fx.fields, &d.fields, |f, _| f.outputs[0].opening[opening::TAG] ^= 1));
    assert!(!twin_differential(&vd, "version 3 d2 input 0 tag", &fx.fields, &d.fields, |f, _| f.inputs[0].opening[opening::TAG + 1] ^= 1));
}

/// `bench/fixtures/<name>` under the crate root (the `pqzk/` manifest builds from a subdirectory).
fn fixture(name: &str) -> std::path::PathBuf {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = if dir.ends_with("pqzk") { dir.parent().unwrap() } else { dir };
    let fixtures = root.join("bench/fixtures");
    std::fs::create_dir_all(&fixtures).unwrap();
    fixtures.join(name)
}
