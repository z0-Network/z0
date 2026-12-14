//! Differential harness: the circuit decision (witness generation + prove + `PaymentVerifier`)
//! against the kernel, and the mutation set of the differential suites.
#![allow(dead_code)]

use std::panic::{catch_unwind, AssertUnwindSafe};

use super::fixture::encode;
use payment_air::{
    checks::{opening, record},
    engine,
    payment::{build_payment, parse_transport_input, KeyMode, TransportFields, PaymentVerifier},
    prove_raw,
};
use z0_relation::{evaluate_transport_payment, TransportContext};

/// Circuit decision for input bytes against the expected context.
pub fn circuit_accepts(v: &PaymentVerifier, bytes: &[u8], ctx: &TransportContext, mode: KeyMode) -> Result<(), String> {
    let f = parse_transport_input(bytes).ok_or("parse")?;
    let built = catch_unwind(AssertUnwindSafe(|| build_payment(&f, ctx, mode))).map_err(|_| "witness generation panicked".to_string())??;
    let proof = match catch_unwind(AssertUnwindSafe(|| prove_raw(&engine(20), built.airs, built.traces))) {
        Ok(Ok(p)) => p,
        Ok(Err(e)) => return Err(format!("{e}")),
        Err(_) => return Err("prover panicked".into()),
    };
    v.verify(&proof, &f.statement, ctx).map_err(|e| format!("{e:?}"))
}

fn report(label: &str, oracle: &Result<impl std::fmt::Debug, impl std::fmt::Debug>, circuit: &Result<(), String>) {
    eprintln!(
        "CASE {label}: oracle {:?} | circuit {:?}",
        oracle.as_ref().map(|_| "accept"),
        circuit.as_ref().map(|_| "accept")
    );
}

/// v1: oracle and circuit on the same bytes. Returns the (agreed) acceptance.
pub fn differential(v: &PaymentVerifier, label: &str, f: &TransportFields, ctx: &TransportContext, mode: KeyMode) -> bool {
    let bytes = encode(f);
    let oracle = evaluate_transport_payment(&bytes, ctx);
    let circuit = circuit_accepts(v, &bytes, ctx, mode);
    report(label, &oracle, &circuit);
    assert_eq!(oracle.is_ok(), circuit.is_ok(), "{label}: oracle and circuit disagree");
    oracle.is_ok()
}

/// d2: `edit` applied to both twins; the oracle decides the v1 twin, the d2 circuit the d2 one.
pub fn twin_differential(v: &PaymentVerifier, label: &str, v1: &TransportFields, d2: &TransportFields, edit: impl Fn(&mut TransportFields, &mut TransportContext)) -> bool {
    twin_differential_in(KeyMode::D2, v, label, v1, d2, edit)
}

/// [`twin_differential`] with the d2 twin proven in `mode` (d2 or its circuit revision 2).
pub fn twin_differential_in(
    mode: KeyMode,
    v: &PaymentVerifier,
    label: &str,
    v1: &TransportFields,
    d2: &TransportFields,
    edit: impl Fn(&mut TransportFields, &mut TransportContext),
) -> bool {
    let (mut a, mut b) = (v1.clone(), d2.clone());
    let (mut ca, mut cb) = (a.context.clone(), b.context.clone());
    edit(&mut a, &mut ca);
    edit(&mut b, &mut cb);
    let oracle = evaluate_transport_payment(&encode(&a), &ca);
    let circuit = circuit_accepts(v, &encode(&b), &cb, mode);
    report(label, &oracle, &circuit);
    assert_eq!(oracle.is_ok(), circuit.is_ok(), "{label}: oracle (v1 twin) and d2 circuit disagree");
    oracle.is_ok()
}

type Edit = Box<dyn Fn(&mut TransportFields, &mut TransportContext)>;

/// The mutation set for a payment's shape (every one is refused by the kernel). Input/output
/// indices: 0, and the last one when the shape has more than one.
pub fn mutation_edits(n_in: usize, n_out: usize) -> Vec<(String, Edit)> {
    let mut v: Vec<(String, Edit)> = vec![];
    let mut ins = vec![0];
    if n_in > 1 {
        ins.push(n_in - 1);
    }
    let mut outs = vec![0];
    if n_out > 1 {
        outs.push(n_out - 1);
    }
    for &u in &ins {
        v.push((format!("input {u} nullifier secret"), Box::new(move |f, _| f.inputs[u].secret[3] ^= 1)));
        v.push((format!("input {u} signature z byte"), Box::new(move |f, _| f.inputs[u].sig[1000] ^= 1)));
        v.push((format!("input {u} signature c~ byte"), Box::new(move |f, _| f.inputs[u].sig[5] ^= 0x80)));
        v.push((format!("input {u} membership sibling"), Box::new(move |f, _| f.inputs[u].siblings[17][9] ^= 1)));
        v.push((format!("input {u} membership index"), Box::new(move |f, _| f.inputs[u].index ^= 1 << 20)));
        v.push((format!("input {u} owner public key"), Box::new(move |f, _| f.inputs[u].pk[100] ^= 1)));
        v.push((format!("input {u} amount"), Box::new(move |f, _| f.inputs[u].opening[opening::AMOUNT + 7] ^= 1)));
        v.push((format!("input {u} creation version"), Box::new(move |f, _| f.inputs[u].opening[opening::CREATION_VERSION + 3] = 2)));
        v.push((format!("input {u} origin record height"), Box::new(move |f, _| f.inputs[u].record[record::HEIGHT + 7] ^= 1)));
        v.push((format!("input {u} origin sibling"), Box::new(move |f, _| f.inputs[u].origin_siblings[1][0] ^= 1)));
    }
    if n_in > 1 {
        v.push(("swap signatures of inputs 0 and 1".into(), Box::new(|f, _| {
            let s = f.inputs[0].sig.clone();
            f.inputs[0].sig = f.inputs[1].sig.clone();
            f.inputs[1].sig = s;
        })));
    }
    for &j in &outs {
        v.push((format!("output {j} encryption randomness"), Box::new(move |f, _| f.outputs[j].m[0] ^= 1)));
        v.push((format!("output {j} recipient key"), Box::new(move |f, _| f.outputs[j].ek[200] ^= 1)));
        v.push((format!("output {j} opening blinding"), Box::new(move |f, _| f.outputs[j].opening[400] ^= 1)));
    }
    v.push(("origin index beyond count".into(), Box::new(|f, c| {
        c.origin_count = 1;
        f.context.origin_count = 1;
    })));
    // (for fixtures whose input 0 is a reward exactly at maturity)
    v.push(("immature reward (parent - 1)".into(), Box::new(|f, c| {
        c.parent_height -= 1;
        f.context.parent_height -= 1;
    })));
    v.push(("carried context differs".into(), Box::new(|f, _| f.context.parent_height += 1)));
    v.push(("statement fee".into(), Box::new(|f, _| {
        let n = f.statement.len();
        f.statement[n - 1] ^= 1;
    })));
    v
}

/// Mutated copies of `f` (fields, context).
pub fn mutations(f: &TransportFields) -> Vec<(String, TransportFields, TransportContext)> {
    mutation_edits(f.inputs.len(), f.outputs.len())
        .into_iter()
        .map(|(label, edit)| {
            let mut g = f.clone();
            let mut c = f.context.clone();
            edit(&mut g, &mut c);
            (label, g, c)
        })
        .collect()
}
