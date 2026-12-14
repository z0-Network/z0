//! A payment proof that leaves out an AIR (here ConservationAir, which mints
//! when absent) must be refused by the engine and by ShapeVerifier, and every AIR of a key must
//! be required.

use std::sync::Arc;

use openvm_circuit_primitives::var_range::VariableRangeCheckerChip;
use openvm_stark_backend::{
    keygen::MultiStarkKeygenBuilder,
    proof::Proof,
    prover::{AirProvingContext, DeviceDataTransporter, ProvingContext},
    AirRef, StarkEngine,
};
use payment_air::{
    checks::{build_checks, le_witness, opening, record, register_checks, ChecksSpec},
    engine,
    ntt::range_bus,
    program::{build, evaluate, ObjId, Program, Witness},
    verifier::{shape_airs, ExpectedStatement, ShapeVerifier, VerifyError},
    Engine, F, SC,
};
use z0_core::Amount;
use z0_relation::{NoteOpening, NoteParameters, NotePolicy, OriginKindClaim, OriginRecord, WalletKeys, NATIVE_ASSET_ID};

const CHAIN: [u8; 32] = [0x31; 32];
const PARENT: u64 = 10_179;

fn note(amount: u64) -> Vec<u8> {
    let w = WalletKeys::generate().unwrap();
    NoteOpening::new_recipient(
        NoteParameters {
            chain_id: CHAIN,
            creation_version: 1,
            asset_id: NATIVE_ASSET_ID,
            amount: Amount::from_atomic(amount),
            serial: [7; 32],
            policy: NotePolicy::Payment,
        },
        &w.recipient_capability(CHAIN).unwrap(),
        [9; 32],
    )
    .unwrap()
    .private_opening_bytes()
    .to_vec()
}

struct Case {
    p: Program,
    spec: ChecksSpec,
    w: Witness,
    st: ExpectedStatement,
    input: Vec<u8>,
    rec: Vec<u8>,
    publics: [ObjId; 5],
}

/// The payment checks program for one input of `amount_in` and one output of `amount_out`, fee 0.
fn case(amount_in: u64, amount_out: u64) -> Case {
    let input = note(amount_in);
    let output = note(amount_out);
    let rec = OriginRecord::new(CHAIN, [1; 64], 2, 1, [0x53; 32], 50, OriginKindClaim::Ordinary).private_record().to_vec();
    let thr1 = (PARENT + 1).checked_sub(10_080);
    let mut p = Program::new();
    let i0 = p.blob(opening::LEN);
    let o0 = p.blob(opening::LEN);
    let r0 = p.blob(record::LEN);
    let (pv, fee, t0, t1, t1v) = (p.public(4), p.public(8), p.public(8), p.public(8), p.public(1));
    let spec = ChecksSpec {
        inputs: vec![i0],
        outputs: vec![o0],
        records: vec![r0],
        protocol_version: (pv, 0),
        fee: (fee, 0),
        t0: (t0, 0),
        t1: (t1, 0),
        t1v: (t1v, 0),
    };
    register_checks(&mut p, &spec);
    let mut st = ExpectedStatement::default();
    st.public.insert(pv, 1u32.to_be_bytes().to_vec());
    st.public.insert(fee, 0u64.to_be_bytes().to_vec());
    st.public.insert(t0, PARENT.to_be_bytes().to_vec());
    st.public.insert(t1, thr1.unwrap_or(0).to_be_bytes().to_vec());
    st.public.insert(t1v, vec![thr1.is_some() as u8]);
    let mut w = Witness::default();
    w.bytes.insert(i0, input.clone());
    w.bytes.insert(o0, output);
    w.bytes.insert(r0, rec.clone());
    for (o, b) in &st.public {
        w.bytes.insert(*o, b.clone());
    }
    Case { p, spec, w, st, input, rec, publics: [i0, o0, fee, pv, t0] }
}

type Traces = Vec<(openvm_stark_backend::p3_matrix::dense::RowMajorMatrix<F>, Vec<F>)>;

fn honest(c: &Case) -> (Vec<AirRef<SC>>, Traces) {
    let nat = evaluate(&c.p, &c.w);
    let built = build(&c.p, &nat);
    let rc = VariableRangeCheckerChip::new(range_bus());
    let (a, t) = build_checks(&c.spec, &nat.vals, &rc);
    let (mut airs, mut traces) = (built.airs, built.traces);
    airs.extend(a);
    traces.extend(t);
    traces.push((rc.generate_trace::<F>(), vec![]));
    airs.push(Arc::new(rc.air));
    (airs, traces)
}

fn prove_without(e: &Engine, pk: &openvm_stark_backend::keygen::types::MultiStarkProvingKey<SC>, traces: Traces, skip: Option<usize>) -> Option<Proof<SC>> {
    let d_pk = e.device().transport_pk_to_device(pk);
    let ctx = ProvingContext::new(
        traces
            .into_iter()
            .enumerate()
            .filter(|(i, _)| Some(*i) != skip)
            .map(|(i, (t, pvs))| (i, AirProvingContext::simple(t, pvs)))
            .collect(),
    );
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| e.prove(&d_pk, ctx))) {
        Ok(Ok(p)) => Some(p),
        _ => None,
    }
}

fn shape_verifier(p: &Program, vk: openvm_stark_backend::keygen::types::MultiStarkVerifyingKey<SC>) -> ShapeVerifier {
    let (_, names) = shape_airs(p);
    let extra_airs = vk.inner.per_air.len() - names.len();
    ShapeVerifier { engine: engine(20), vk, program: p.clone(), names, extra_airs, prep: None, encoding: Default::default() }
}

/// A minting proof (1 atom in, 1,000,000 out, fee 0, ConservationAir and its byte lookups left
/// out) with the required keys: refused. With an all-optional key, ShapeVerifier still refuses.
#[test]
fn omitted_conservation_air_is_refused() {
    let c = case(1, 1_000_000);
    let [i0, o0, fee, _, _] = c.publics;
    let mut pa = c.p.clone();
    pa.extra_lookups.retain(|&(o, off, len)| {
        let amount_or_asset = (o == i0 || o == o0) && ((off == opening::AMOUNT && len == 8) || (off == opening::ASSET && len == 32));
        !(amount_or_asset || (o == fee && off == 0 && len == 8))
    });
    let nat = evaluate(&pa, &c.w);
    let built = build(&pa, &nat);
    let conservation = built.airs.len() + 2; // build_checks order: version, maturity, conservation
    let rc = VariableRangeCheckerChip::new(range_bus());
    let (a, t) = build_checks(&c.spec, &nat.vals, &VariableRangeCheckerChip::new(range_bus()));
    let (d, _) = le_witness(&c.input[opening::CREATION_VERSION..opening::CREATION_VERSION + 4], &1u32.to_be_bytes());
    d.iter().for_each(|&x| rc.add_count(x as u32, 8));
    let (d, _) = le_witness(&c.rec[record::HEIGHT..record::HEIGHT + 8], &PARENT.to_be_bytes());
    d.iter().for_each(|&x| rc.add_count(x as u32, 8));
    let (mut airs, mut traces) = (built.airs, built.traces);
    airs.extend(a);
    traces.extend(t);
    traces.push((rc.generate_trace::<F>(), vec![]));
    airs.push(Arc::new(rc.air));

    let e = engine(20);
    // the engine's own keygen (z0 fork) and payment_air::keygen: every AIR required
    #[cfg(feature = "pqzk")]
    assert!(e.keygen(&airs).1.inner.per_air.iter().all(|a| a.is_required), "engine keygen: every AIR required");
    let (pk, vk) = payment_air::keygen(&e, &airs);
    assert!(vk.inner.per_air.iter().all(|a| a.is_required));
    if let Some(proof) = prove_without(&e, &pk, traces.clone(), Some(conservation)) {
        assert!(e.verify(&vk, &proof).is_err(), "engine.verify refuses the proof without ConservationAir");
        let r = shape_verifier(&pa, vk.clone()).verify(&proof, &c.st);
        assert!(matches!(r, Err(VerifyError::AirAbsent { air }) if air == conservation), "{r:?}");
    }

    // An all-optional key (upstream keygen): the prover mints, the node refuses.
    let mut b = MultiStarkKeygenBuilder::new(e.config().clone());
    airs.iter().for_each(|a| {
        b.add_air(a.clone());
    });
    let old_pk = b.generate_pk().unwrap();
    let old_vk = old_pk.get_vk();
    let proof = prove_without(&e, &old_pk, traces, Some(conservation)).expect("prove with the optional key");
    assert!(proof.trace_vdata[conservation].is_none());
    let r = shape_verifier(&pa, old_vk.clone()).verify(&proof, &c.st);
    assert!(matches!(r, Err(VerifyError::OptionalAir { air: 0 })), "{r:?}");
    assert!(ShapeVerifier::from_vk(engine(20), pa.clone(), old_vk).is_err(), "a pinned key with optional AIRs is refused");
    let r = shape_verifier(&pa, vk.clone()).verify(&proof, &c.st);
    assert!(matches!(r, Err(VerifyError::AirAbsent { air }) if air == conservation), "{r:?}");
    assert!(e.verify(&vk, &proof).is_err());
    eprintln!("absent AIR: 1 atom in, 1,000,000 out without ConservationAir: refused");
}

/// An honest proof verifies; the same proof with any one AIR removed is refused.
#[test]
fn every_air_is_required() {
    let c = case(1, 1);
    let (airs, traces) = honest(&c);
    let e = engine(20);
    let (pk, vk) = payment_air::keygen(&e, &airs);
    assert!(vk.inner.per_air.iter().all(|a| a.is_required));
    let proof = prove_without(&e, &pk, traces, None).expect("honest proof");
    let sv = shape_verifier(&c.p, vk.clone());
    sv.verify(&proof, &c.st).expect("honest proof verifies");
    for i in 0..airs.len() {
        let mut p = proof.clone();
        p.trace_vdata[i] = None;
        p.public_values[i].clear();
        assert!(e.verify(&vk, &p).is_err(), "engine accepts a proof without AIR {i}");
        let r = sv.verify(&p, &c.st);
        assert!(matches!(r, Err(VerifyError::AirAbsent { air }) if air == i), "AIR {i}: {r:?}");
    }
    eprintln!("every one of {} AIRs is required", airs.len());
}
