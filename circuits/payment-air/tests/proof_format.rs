//! Proof format of the zero-knowledge suite: WHIR geometry of the pinned parameter set, size of a
//! 1x2 payment on the wire, and refusal of changed proofs.
#![cfg(feature = "pqzk")]
#[path = "common/fixture.rs"]
mod fixture;

use fixture::{build, Keys, Opts};
use openvm_stark_backend::{
    codec::{Decode, Encode},
    keygen::types::MultiStarkVerifyingKey,
    p3_field::PrimeCharacteristicRing,
    proof::Proof,
    pruned_paths,
    prover::{AirProvingContext, DeviceDataTransporter, ProvingContext},
    StarkEngine, StarkProtocolConfig,
};
use payment_air::{
    engine,
    payment::{build_payment, setup_airs, KeyMode, Shape},
    suite::{encode_vk, sha3_hex, SuiteVerifier, MANIFEST},
    wire::{self, Encoding, Prep},
    Engine, EF, F, PARAMS_ID, SC,
};

/// Wire bytes in the byte form of the key mode of the run.
fn to_wire(e: &Engine, vk: &MultiStarkVerifyingKey<SC>, proof: &Proof<SC>, prep: Option<&Prep>) -> Vec<u8> {
    wire::encode(e, vk, proof, prep, Encoding::of(key_mode())).unwrap()
}

fn from_wire(e: &Engine, vk: &MultiStarkVerifyingKey<SC>, bytes: &[u8], pvs: &[Vec<F>], prep: Option<&Prep>) -> Result<(), String> {
    from_wire_as(e, vk, bytes, pvs, prep, Encoding::of(key_mode()))
}

fn from_wire_as(
    e: &Engine,
    vk: &MultiStarkVerifyingKey<SC>,
    bytes: &[u8],
    pvs: &[Vec<F>],
    prep: Option<&Prep>,
    enc: Encoding,
) -> Result<(), String> {
    let w = wire::decode(e, vk, bytes, pvs.to_vec(), prep, enc)?;
    wire::verify(e, vk, &w, prep)
}

/// The key mode of the size runs: `PA2_MODE=d2n` for circuit revision 2, else d2.
fn key_mode() -> KeyMode {
    match std::env::var("PA2_MODE").as_deref() {
        Ok("d2n") => KeyMode::D2N,
        Ok("d2g") => KeyMode::D2G,
        _ => KeyMode::D2,
    }
}

#[test]
fn fold2_payment_proof_verifies_and_changed_proofs_fail() {
    assert_eq!(PARAMS_ID, "fork-pq128-zk-m5pre-k2-list4");
    let e = engine(20);
    let params = e.config().params().clone();
    let queries: Vec<usize> = params.whir.rounds.iter().map(|r| r.num_queries).collect();
    assert_eq!((params.whir.k, params.log_blowup, queries.as_slice()), (2, 2, &[315usize, 197, 143, 113, 93][..]));
    assert_eq!(params.whir.proximity, openvm_stark_backend::WhirProximityStrategy::ListDecoding { m: 4 });
    assert_eq!(params.log_final_poly_len(), 10);

    let dir = std::env::temp_dir().join(format!("pa2-format-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let keys = Keys::generate(1, 2);
    let o = Opts { reward: false, fee: 2, multi_asset: false, skew: 0 };
    let a = build(&keys, 61, true, o);
    let built = build_payment(&a.fields, &a.fields.context, KeyMode::D2).unwrap();
    let (pk, vk) = payment_air::keygen(&e, &built.airs);
    let vk_bytes = encode_vk(&vk);
    std::fs::write(dir.join("vk_1x2.bin"), &vk_bytes).unwrap();
    let manifest = format!("1 2 {} vk_1x2.bin\n", sha3_hex(&vk_bytes));
    std::fs::write(dir.join(MANIFEST), &manifest).unwrap();
    let s = SuiteVerifier::load(&dir, &sha3_hex(manifest.as_bytes()), KeyMode::D2).expect("suite loads");
    std::fs::remove_dir_all(&dir).ok();
    let sv = s.shape(Shape::new(1, 2).unwrap()).unwrap();
    let prep = sv.inner.prep.as_ref();
    assert!(prep.is_some(), "the suite rebuilds the preprocessed commitment");

    let t = std::time::Instant::now();
    let d_pk = e.device().transport_pk_to_device(&pk);
    let ctx = ProvingContext::new(built.traces.into_iter().map(|(t, pv)| AirProvingContext::simple(t, pv)).enumerate().collect());
    let proof = e.prove(&d_pk, ctx).expect("proves");
    let prove_s = t.elapsed().as_secs_f64();
    let body = proof.encode_to_vec().unwrap();
    let t = std::time::Instant::now();
    let bytes = sv.encode(&proof).unwrap();
    let encode_s = t.elapsed().as_secs_f64();
    let t = std::time::Instant::now();
    s.verify(&a.fields.statement, &bytes, &a.fields.context).expect("the payment verifies");
    let verify_s = t.elapsed().as_secs_f64();
    let t = std::time::Instant::now();
    e.verify(&vk, &proof).unwrap();
    let engine_verify_s = t.elapsed().as_secs_f64();
    let hasher = e.config().hasher();
    let queries =
        openvm_stark_backend::verifier::verify_queries(e.config(), &vk, &proof, &mut e.initial_transcript()).unwrap();

    let w = &proof.whir_proof;
    let rows: usize = w.initial_round_opened_rows.iter().map(|c| c.len() * c[0].len() * c[0][0].len()).sum();
    eprintln!(
        "1x2 {PARAMS_ID}: {} bytes on the wire ({} with full paths), prove {prove_s:.1} s, encode {encode_s:.2} s,          verify from bytes {verify_s:.2} s (engine alone {engine_verify_s:.2} s), opened rows {rows} elements x 4 bytes, widths {:?}",
        bytes.len(),
        body.len(),
        w.initial_round_opened_rows.iter().map(|c| c[0][0].len()).collect::<Vec<_>>(),
    );
    assert_eq!(w.initial_round_opened_rows[0].len(), 315);
    assert_eq!(w.initial_round_opened_rows[0][0].len(), 4);
    assert_eq!(w.codeword_opened_values.iter().map(Vec::len).collect::<Vec<_>>(), [197, 143, 113, 93]);
    assert!(w.codeword_opened_values.iter().all(|r| r.iter().all(|q| q.len() == 4)));
    // 4,142,309 bytes with folding factor 4, full paths and 4 bytes per field element
    assert!(bytes.len() < 2_000_000, "{} bytes", bytes.len());

    // a changed proof either has no wire encoding or its bytes are refused
    let refused = |p: &Proof<SC>, what: &str| {
        assert!(e.verify(&vk, p).is_err(), "{what}: engine");
        if let Ok(b) = pruned_paths::encode(p, hasher, e.config().params().whir.leaf, &queries, prep) {
            assert!(s.verify(&a.fields.statement, &b, &a.fields.context).is_err(), "{what}: wire");
        }
    };
    let mut bad = proof.clone();
    bad.whir_proof.initial_round_opened_rows[0][0][0][0] += F::ONE;
    refused(&bad, "opened row of the common main");
    let mut bad = proof.clone();
    let last = bad.whir_proof.initial_round_opened_rows.len() - 1;
    let q = bad.whir_proof.initial_round_opened_rows[last].len() - 1;
    bad.whir_proof.initial_round_opened_rows[last][q][3][0] += F::ONE;
    refused(&bad, "opened row of the last commitment");
    for round in 0..3 {
        let mut bad = proof.clone();
        bad.whir_proof.codeword_opened_values[round][0][0] += EF::ONE;
        refused(&bad, "codeword value");
        let mut bad = proof.clone();
        let other = bad.whir_proof.codeword_merkle_proofs[round][1][0];
        bad.whir_proof.codeword_merkle_proofs[round][0][0] = other;
        refused(&bad, "codeword Merkle path");
    }
    let mut bad = proof.clone();
    let other = bad.whir_proof.initial_round_merkle_proofs[0][1][0];
    bad.whir_proof.initial_round_merkle_proofs[0][0][0] = other;
    refused(&bad, "initial Merkle path");
    let mut bad = proof.clone();
    bad.whir_proof.final_poly[0] += EF::ONE;
    refused(&bad, "final polynomial");
    let mut bad = proof.clone();
    *bad.whir_proof.ood_values.last_mut().unwrap() += EF::ONE;
    refused(&bad, "out-of-domain value");
    let mut bad = proof.clone();
    bad.batch_constraint_proof.column_openings[0][0][0] += EF::ONE;
    refused(&bad, "column opening");
    // rotations only where read: one more opening, or one fewer, is refused
    let (sent, dropped) = rotations(&vk);
    eprintln!("1x2 rotated openings: {sent} sent, {dropped} not read on the next row and not sent");
    assert!(sent > 0 && dropped > 0);
    let at = |read: bool| {
        let order = trace_order(&vk, &proof);
        order.iter().enumerate().find_map(|(t, &air)| {
            let rot = vk.inner.per_air[air].rot_columns();
            if !vk.inner.per_air[air].params.need_rot {
                return None;
            }
            rot.iter().enumerate().find_map(|(p, cols)| {
                let j = cols.iter().position(|&r| r == read)?;
                Some((t, p, j + cols[..j].iter().filter(|&&r| r).count() + 1))
            })
        })
    };
    let (t, p, i) = at(false).unwrap();
    let mut bad = proof.clone();
    bad.batch_constraint_proof.column_openings[t][p].insert(i, EF::ZERO);
    refused(&bad, "a rotation nothing reads");
    let (t, p, i) = at(true).unwrap();
    let mut bad = proof.clone();
    bad.batch_constraint_proof.column_openings[t][p].remove(i);
    refused(&bad, "a rotation left out");
    let mut bad = proof.clone();
    let r = bad.whir_proof.codeword_opened_values.len() - 1;
    bad.whir_proof.codeword_opened_values[r].pop();
    bad.whir_proof.codeword_merkle_proofs[r].pop();
    bad.whir_proof.codeword_salts[r].pop();
    assert!(
        pruned_paths::encode(&bad, hasher, e.config().params().whir.leaf, &queries, prep)
            .map_or(true, |b| s.verify(&a.fields.statement, &b, &a.fields.context).is_err()),
        "one query fewer in the last round"
    );
    // the encoding with full paths is not accepted on the wire
    assert!(s.verify(&a.fields.statement, &body, &a.fields.context).is_err());
    // the same proof with the preprocessed openings in the bytes, and in an earlier revision
    let with_prep = pruned_paths::encode(&proof, hasher, e.config().params().whir.leaf, &queries, None).unwrap();
    assert!(with_prep.len() > bytes.len());
    assert!(s.verify(&a.fields.statement, &with_prep, &a.fields.context).is_err());
    let mut old = bytes.clone();
    old[1] = (old[1] & 0xf0) | (pruned_paths::WIRE_REVISION as u8 - 1);
    assert!(s.verify(&a.fields.statement, &old, &a.fields.context).unwrap_err().contains("revision"));
    // rows that are not the key's are not encoded
    let mut bad = proof.clone();
    bad.whir_proof.initial_round_opened_rows[1][0][0][0] += F::ONE;
    assert!(pruned_paths::encode(&bad, hasher, e.config().params().whir.leaf, &queries, prep).is_err());
    // round trip: the bytes decode to the proof
    from_wire(&e, &vk, &bytes, &proof.public_values, prep).expect("verifies from bytes");
    let (back, _) = pruned_paths::decode::<SC>(&bytes, proof.public_values.clone(), e.config().params().whir.leaf, prep).unwrap();
    assert_eq!(back.public_values, proof.public_values);
    assert_eq!(back.whir_proof.codeword_opened_values, proof.whir_proof.codeword_opened_values);
    assert_eq!(back.whir_proof.initial_round_opened_rows[0], proof.whir_proof.initial_round_opened_rows[0]);
    // other public values
    let mut pvs = proof.public_values.clone();
    pvs.iter_mut().find(|v| !v.is_empty()).unwrap()[0] += F::ONE;
    assert!(from_wire(&e, &vk, &bytes, &pvs, prep).is_err());

    // one flipped bit at 96 places spread over the encoding, and truncation
    for i in 0..96 {
        let mut b = bytes.clone();
        let at = 4 + i * (b.len() - 5) / 95;
        b[at] ^= 1 << (i % 8);
        assert!(s.verify(&a.fields.statement, &b, &a.fields.context).is_err(), "flipped bit at byte {at}");
    }
    assert!(s.verify(&a.fields.statement, &bytes[..bytes.len() - 1], &a.fields.context).is_err());
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(s.verify(&a.fields.statement, &longer, &a.fields.context).is_err());
    assert!(Proof::<SC>::decode_from_bytes(&body).is_ok());
}

/// Suite `pa2-d2n-pqzk`: set a with coset leaves. A 1x2 payment verifies from its wire bytes,
/// changed bytes are refused, and the launch suite does not take them.
#[test]
fn d2n_coset_payment_verifies_from_bytes_and_changed_bytes_fail() {
    let e = payment_air::engine_for(KeyMode::D2N, 20);
    let params = e.config().params().clone();
    let queries: Vec<usize> = params.whir.rounds.iter().map(|r| r.num_queries).collect();
    assert_eq!(queries, [303, 180, 134, 107, 89]);
    assert_eq!(params.whir.leaf, openvm_stark_backend::MerkleLeaf::Coset);
    assert_eq!(engine(20).config().params().whir.leaf, openvm_stark_backend::MerkleLeaf::Row);

    let dir = std::env::temp_dir().join(format!("pa2-d2n-format-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let keys = Keys::generate(1, 2);
    let o = Opts { reward: false, fee: 2, multi_asset: false, skew: 0 };
    let a = build(&keys, 61, true, o);
    let built = build_payment(&a.fields, &a.fields.context, KeyMode::D2N).unwrap();
    let (pk, vk) = payment_air::keygen(&e, &built.airs);
    let vk_bytes = encode_vk(&vk);
    std::fs::write(dir.join("vk_1x2.bin"), &vk_bytes).unwrap();
    let manifest = format!("1 2 {} vk_1x2.bin\n", sha3_hex(&vk_bytes));
    std::fs::write(dir.join(MANIFEST), &manifest).unwrap();
    let pin = sha3_hex(manifest.as_bytes());
    let s = SuiteVerifier::load(&dir, &pin, KeyMode::D2N).expect("suite loads");
    let sv = s.shape(Shape::new(1, 2).unwrap()).unwrap();
    let prep = sv.inner.prep.as_ref();
    assert!(prep.is_some(), "the suite rebuilds the preprocessed commitment");

    let d_pk = e.device().transport_pk_to_device(&pk);
    let ctx = ProvingContext::new(built.traces.into_iter().map(|(t, pv)| AirProvingContext::simple(t, pv)).enumerate().collect());
    let proof = e.prove(&d_pk, ctx).expect("proves");
    let bytes = sv.encode(&proof).unwrap();
    eprintln!("1x2 d2n set a, coset leaves: {} bytes on the wire", bytes.len());
    s.verify(&a.fields.statement, &bytes, &a.fields.context).expect("the payment verifies");
    from_wire_as(&e, &vk, &bytes, &proof.public_values, prep, Encoding::Dense).expect("verifies from bytes");
    // the launch engine reads the same bytes as row leaves: refused
    assert!(from_wire(&engine(20), &vk, &bytes, &proof.public_values, None).is_err());
    let mut pvs = proof.public_values.clone();
    pvs.iter_mut().find(|v| !v.is_empty()).unwrap()[0] += F::ONE;
    assert!(from_wire_as(&e, &vk, &bytes, &pvs, prep, Encoding::Dense).is_err());
    for i in 0..96 {
        let mut b = bytes.clone();
        let at = 4 + i * (b.len() - 5) / 95;
        b[at] ^= 1 << (i % 8);
        assert!(s.verify(&a.fields.statement, &b, &a.fields.context).is_err(), "flipped bit at byte {at}");
    }
    assert!(s.verify(&a.fields.statement, &bytes[..bytes.len() - 1], &a.fields.context).is_err());
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(s.verify(&a.fields.statement, &longer, &a.fields.context).is_err());
    std::fs::remove_dir_all(&dir).ok();
}

/// Size and cost of one shape with note version 3, e.g. `PA2_SHAPE=8x2`.
#[test]
#[ignore]
fn fold2_shape_size() {
    let shape = std::env::var("PA2_SHAPE").unwrap_or_else(|_| "2x2".into());
    let (n_in, n_out) = shape.split_once('x').map(|(i, o)| (i.parse().unwrap(), o.parse().unwrap())).unwrap();
    let e = payment_air::engine_for(key_mode(), 20);
    let dir = std::env::temp_dir().join(format!("pa2-shape-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let keys = Keys::generate(n_in, n_out);
    let o = Opts { reward: false, fee: 2, multi_asset: false, skew: 0 };
    let a = fixture::build_v(&keys, 61, true, o, 10_080, fixture::PARENT, 3);
    let built = build_payment(&a.fields, &a.fields.context, key_mode()).unwrap();
    let (pk, vk) = payment_air::keygen(&e, &built.airs);
    let vk_bytes = encode_vk(&vk);
    std::fs::write(dir.join("vk.bin"), &vk_bytes).unwrap();
    let manifest = format!("note 3\n{n_in} {n_out} {} vk.bin\n", sha3_hex(&vk_bytes));
    std::fs::write(dir.join(MANIFEST), &manifest).unwrap();
    let s = SuiteVerifier::load(&dir, &sha3_hex(manifest.as_bytes()), key_mode()).expect("suite loads");
    std::fs::remove_dir_all(&dir).ok();

    let t = std::time::Instant::now();
    let d_pk = e.device().transport_pk_to_device(&pk);
    // the device key holds its own copy: 8x2 does not fit in 14 GB with both
    drop(pk);
    drop(built.airs);
    let ctx = ProvingContext::new(built.traces.into_iter().map(|(t, pv)| AirProvingContext::simple(t, pv)).enumerate().collect());
    let proof = e.prove(&d_pk, ctx).expect("proves");
    let prove_s = t.elapsed().as_secs_f64();
    drop(d_pk);
    let body = proof.encode_to_vec().unwrap();
    let bytes = s.shape(Shape::new(n_in, n_out).unwrap()).unwrap().encode(&proof).unwrap();
    let hwm = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("VmHWM")).map(|l| l.split_whitespace().collect::<Vec<_>>().join(" ")))
        .unwrap_or_default();
    eprintln!("{shape} {PARAMS_ID} v3: {} bytes on the wire ({} with full paths), prove {prove_s:.1} s, {hwm}", bytes.len(), body.len());
    let t = std::time::Instant::now();
    s.verify(&a.fields.statement, &bytes, &a.fields.context).expect("the payment verifies");
    let verify_s = t.elapsed().as_secs_f64();
    let t = std::time::Instant::now();
    e.verify(&vk, &proof).unwrap();
    eprintln!("{shape}: verify from bytes {verify_s:.2} s (engine alone {:.2} s)", t.elapsed().as_secs_f64());
    let mut b = bytes.clone();
    let at = b.len() / 2;
    b[at] ^= 1;
    assert!(s.verify(&a.fields.statement, &b, &a.fields.context).is_err());
}

/// One payment under another parameter set, measured from the wire: `PA2_VARIANT` is `h21`
/// (folding factor 2 at stacked height 2^21), `rate8` (folding factor 2 at rate 1/8), `johnson`
/// (the experimental Johnson preset) or a spec (see `spec_params`). `PA2_SHAPE` (default `1x2`)
/// picks the shape; with `PA2_KEYS` set the verifying key and its manifest are written there.
#[test]
#[ignore]
fn fold2_variant_size() {
    use openvm_stark_backend::soundness::pq::{PqEstimate, PqTarget};
    use openvm_stark_sdk::config::pq::{p24_hash_spec, pq_app_params_fold2, pq_app_params_fold2_johnson_m2, whir_round_query_bits};
    let variant = std::env::var("PA2_VARIANT").unwrap_or_else(|_| "h21".into());
    use openvm_stark_backend::WhirProximityStrategy as Px;
    // every round at 261 bits or more (round 0 of the launch set has 260.38)
    let custom = |log_blowup: usize, proximity: Px| {
        let b = pq_app_params_fold2(20).unwrap();
        openvm_stark_backend::SystemParams::new(
            log_blowup,
            b.l_skip,
            b.n_stack,
            b.w_stack,
            10,
            0,
            0,
            proximity,
            261,
            b.logup,
            b.max_constraint_degree,
            0,
            2,
        )
    };
    let params = match variant.as_str() {
        "base" => pq_app_params_fold2(20).unwrap(),
        "launch" => payment_air::params(20),
        "h21" => pq_app_params_fold2(21).unwrap(),
        "johnson" => pq_app_params_fold2_johnson_m2(20).unwrap(),
        "rate8" => custom(3, Px::UniqueDecoding),
        "johnson_r8" => custom(3, Px::SplitUniqueList { m: 2, list_start_round: 1 }),
        "johnson_d" => custom(3, Px::ListDecoding { m: 2 }),
        v => spec_params(v),
    };
    let queries: Vec<usize> = params.whir.rounds.iter().map(|r| r.num_queries).collect();
    let bits = whir_round_query_bits(&params);
    let refereed = openvm_stark_sdk::config::pq::refereed_estimate(&params);
    let e: payment_air::Engine = StarkEngine::new(params);
    let shape = std::env::var("PA2_SHAPE").unwrap_or_else(|_| "1x2".into());
    let (n_in, n_out) = shape.split_once('x').map(|(i, o)| (i.parse().unwrap(), o.parse().unwrap())).unwrap();
    let keys = Keys::generate(n_in, n_out);
    let o = Opts { reward: false, fee: 2, multi_asset: false, skew: 0 };
    let a = build(&keys, 61, true, o);
    let built = build_payment(&a.fields, &a.fields.context, key_mode()).unwrap();
    let cells: usize = built.traces.iter().map(|(t, _)| t.values.len().max(t.width << 4)).sum();
    eprintln!("{shape} {variant}: {} AIRs, {cells} main cells", built.airs.len());
    let (pk, vk) = payment_air::keygen(&e, &built.airs);
    if let Some(dir) = std::env::var("PA2_KEYS").ok().filter(|d| !d.is_empty()) {
        let dir = std::path::Path::new(&dir);
        std::fs::create_dir_all(dir).unwrap();
        let vk_bytes = encode_vk(&vk);
        let name = format!("vk_{shape}.bin");
        std::fs::write(dir.join(&name), &vk_bytes).unwrap();
        let manifest = format!("note 3\n{n_in} {n_out} {} {name}\n", sha3_hex(&vk_bytes));
        std::fs::write(dir.join(format!("{MANIFEST}.{shape}")), &manifest).unwrap();
        eprintln!("{shape} {variant}: vk {} bytes, manifest sha3 {}", vk_bytes.len(), sha3_hex(manifest.as_bytes()));
    }
    let est = PqEstimate::estimate_for_vk(&vk, p24_hash_spec(), PqTarget::QROM_128);
    let est_ref = PqEstimate::estimate_for_vk_with_bound(
        openvm_stark_backend::soundness::GapBound::Bciks20,
        &vk,
        p24_hash_spec(),
        PqTarget::QROM_128,
    );
    let t = std::time::Instant::now();
    let d_pk = e.device().transport_pk_to_device(&pk);
    drop(pk);
    let ctx = ProvingContext::new(built.traces.into_iter().map(|(t, pv)| AirProvingContext::simple(t, pv)).enumerate().collect());
    let proof = e.prove(&d_pk, ctx).expect("proves");
    let prove_s = t.elapsed().as_secs_f64();
    drop(d_pk);
    let prep = wire::prep_tree(&e, &vk, &built.airs).unwrap();
    let bytes = to_wire(&e, &vk, &proof, prep.as_ref());
    let pvs = &proof.public_values;
    let t = std::time::Instant::now();
    from_wire(&e, &vk, &bytes, pvs, prep.as_ref()).expect("verifies from bytes");
    let verify_s = t.elapsed().as_secs_f64();
    let hwm = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("VmHWM")).map(|l| l.split_whitespace().collect::<Vec<_>>().join(" ")))
        .unwrap_or_default();
    eprintln!(
        "{shape} {variant}: {} bytes on the wire, prove {prove_s:.1} s, verify from bytes {verify_s:.2} s, {hwm}, queries {queries:?}, \
         round bits {bits:.2?}, rbr {:.2}, security {:.2}, target met {}, refereed {:.2} (vk {:.2})",
        bytes.len(),
        est.rbr_bits,
        est.security_bits,
        est.meets_target(),
        refereed.security_bits,
        est_ref.security_bits,
    );
    eprintln!("{shape} {variant} levers: {}", wire_levers(&e, &vk, &proof));
    eprintln!("{}", breakdown(&e, &vk, &proof, bytes.len(), prep.is_some(), &built.airs));
    let n = bytes.len();
    for at in [0, n / 4, n / 2, 3 * n / 4, n - 1] {
        let mut b = bytes.clone();
        b[at] ^= 1;
        assert!(from_wire(&e, &vk, &b, pvs, prep.as_ref()).is_err(), "flipped byte {at} of {n} accepted");
    }
    eprintln!("{shape} {variant}: five flipped bytes refused");
}

/// Parameters from a spec `b<log blowup>k<k>h<log height>[u|s<m>|l<m>][g<query pow bits>][f<log final len>]`,
/// e.g. `b2k2h20l4g16`: `u` unique decoding, `s<m>` list decoding from round 1, `l<m>` in every
/// round. With `r<m>` the set is the checked tuned preset: round 0 at `l<m>` (unique decoding
/// without it), later rounds at `r<m>`, `w<width>` the stacked width bound, no grinding.
/// Every round gets at least 261 bits including the grinding bits.
fn spec_params(spec: &str) -> openvm_stark_backend::SystemParams {
    use openvm_stark_backend::WhirProximityStrategy as Px;
    let num = |tag: char| -> Option<usize> {
        let at = spec.find(tag)? + 1;
        spec[at..].chars().take_while(char::is_ascii_digit).collect::<String>().parse().ok()
    };
    if let Some(rest) = num('r') {
        let t = openvm_stark_sdk::config::pq::WhirTuning {
            log_stacked_height: num('h').unwrap_or(20),
            log_blowup: num('b').unwrap_or(2),
            k: num('k').unwrap_or(2),
            log_final_poly_len: num('f').unwrap_or(10),
            first: num('l').unwrap_or(0),
            rest,
            w_stack: num('w').unwrap_or(2048),
        };
        return openvm_stark_sdk::config::pq::pq_app_params_tuned(t).expect("tuned set meets the target");
    }
    let px = if let Some(m) = num('s') {
        Px::SplitUniqueList { m, list_start_round: 1 }
    } else if let Some(m) = num('l') {
        Px::ListDecoding { m }
    } else {
        Px::UniqueDecoding
    };
    let h = num('h').unwrap_or(20);
    let b = openvm_stark_sdk::config::pq::pq_app_params_fold2(h).unwrap();
    openvm_stark_backend::SystemParams::new(
        num('b').unwrap_or(2),
        b.l_skip,
        b.n_stack,
        b.w_stack,
        num('f').unwrap_or(10),
        0,
        0,
        px,
        261,
        b.logup,
        b.max_constraint_degree,
        num('g').unwrap_or(0),
        num('k').unwrap_or(2),
    )
}

/// Queries and bits of candidate parameter sets at stacked height 2^20 (no proof): the engine's
/// estimator (list-decoding rounds on the BCHKS25 bound, grinding not credited) and the WHIR
/// query term with the grinding bits added.
#[test]
#[ignore]
fn param_sweep() {
    use openvm_stark_backend::soundness::pq::{PqTarget, PqWorkload};
    use openvm_stark_sdk::config::pq::{estimate, whir_round_query_bits};
    let specs = std::env::var("PA2_SWEEP").unwrap_or_else(|_| {
        let mut v = vec![];
        for b in [2, 3] {
            for k in [2, 3, 4] {
                for px in ["u", "s2", "s4", "s8", "l2", "l3", "l4", "l8"] {
                    for g in [0, 16, 20, 24] {
                        v.push(format!("b{b}k{k}h20{px}g{g}"));
                    }
                }
            }
        }
        v.join(" ")
    });
    for spec in specs.split_whitespace() {
        let p = spec_params(spec);
        let est = estimate::<SC>(&p, PqWorkload::app_family(&p), PqTarget::QROM_128);
        let q: Vec<usize> = p.whir.rounds.iter().map(|r| r.num_queries).collect();
        let g = p.whir.query_phase_pow_bits as f64;
        let bits: Vec<String> = whir_round_query_bits(&p).iter().map(|b| format!("{:.1}", b + g)).collect();
        eprintln!(
            "sweep {spec}: queries {q:?} query bits with grinding [{}] estimator rbr {:.2} whir {:.2} security {:.2} met {}",
            bits.join(", "),
            est.rbr_bits,
            est.whir_bits,
            est.security_bits,
            est.meets_target(),
        );
    }
}

/// Wire bytes of `proof` by part and WHIR round (31-bit packing, so a part is its element count
/// times 31 bits), and the column openings per AIR type.
fn breakdown(
    e: &payment_air::Engine,
    vk: &MultiStarkVerifyingKey<SC>,
    proof: &Proof<SC>,
    total: usize,
    prep: bool,
    airs: &[openvm_stark_backend::AirRef<SC>],
) -> String {
    let queries =
        openvm_stark_backend::verifier::verify_queries(e.config(), vk, proof, &mut e.initial_transcript()).unwrap();
    let sibs = pruned_paths::sent_siblings(proof, e.config().hasher(), e.config().params().whir.leaf, &queries, prep).unwrap();
    let b = |elems: usize| elems * 31 / 8;
    let d = 10;
    let w = &proof.whir_proof;
    let order = trace_order(vk, proof);
    let mut prep_vals = 0;
    let mut by_air: std::collections::BTreeMap<String, [usize; 4]> = Default::default();
    for (t, &air) in order.iter().enumerate() {
        let a = &vk.inner.per_air[air];
        let parts = &proof.batch_constraint_proof.column_openings[t];
        if a.preprocessed_data.is_some() {
            prep_vals += parts[1].len();
        }
        let name = airs[air].name();
        let name = name.rsplit("::").next().unwrap_or(&name).to_string();
        let s = by_air.entry(name).or_default();
        s[0] += 1;
        s[1] += a.params.width.common_main + a.params.width.cached_mains.iter().sum::<usize>();
        s[2] += a.params.width.preprocessed.unwrap_or(0);
        s[3] += parts.iter().map(Vec::len).sum::<usize>();
    }
    let openings: usize = proof.batch_constraint_proof.column_openings.iter().flatten().map(Vec::len).sum();
    let mut rows = vec![];
    let mut sum = 0;
    let mut row = |name: String, bytes: usize| {
        sum += bytes;
        rows.push(format!("{name} {bytes}"));
    };
    row(format!("column openings ({openings} values)"), b(openings * d));
    row(format!("  of which preprocessed ({prep_vals} values)"), 0);
    let mut s = sibs.iter();
    let main_rows: usize = w.initial_round_opened_rows.iter().enumerate().filter(|&(c, _)| !(prep && c == 1)).map(|(_, c)| c.iter().flatten().map(Vec::len).sum::<usize>()).sum();
    row(format!("round 0 rows ({} queries)", queries[0].len()), b(main_rows));
    row("round 0 salts".into(), b(w.initial_round_salts.iter().flatten().map(Vec::len).sum()));
    let n0 = w.initial_round_merkle_proofs.len() - usize::from(prep);
    let s0: usize = s.by_ref().take(n0).sum();
    row(format!("round 0 siblings ({s0})"), b(s0 * 16));
    for (r, vals) in w.codeword_opened_values.iter().enumerate() {
        let n: usize = vals.iter().map(Vec::len).sum();
        let salts: usize = w.codeword_salts[r].iter().map(Vec::len).sum();
        let sib = *s.next().unwrap();
        row(format!("round {} values ({} queries)", r + 1, vals.len()), b(n * d));
        row(format!("round {} salts", r + 1), b(salts * d));
        row(format!("round {} siblings ({sib}, depth {})", r + 1, w.codeword_merkle_proofs[r].first().map_or(0, Vec::len)), b(sib * 16));
    }
    row(format!("final polynomial ({})", w.final_poly.len()), b(w.final_poly.len() * d));
    let other = total as i64 - sum as i64;
    rows.push(format!("sumchecks, ood, gkr, zk, header {other}"));
    rows.push(format!("total {total}"));
    let airs: Vec<String> = by_air.iter().map(|(n, s)| format!("{n} x{} main {} prep {} openings {}", s[0], s[1], s[2], s[3])).collect();
    format!("breakdown: {}\nairs: {}", rows.join("; "), airs.join("; "))
}

/// The verifier's AIRs, built without a witness, have the preprocessed traces of a payment's.
#[test]
fn setup_airs_have_the_preprocessed_traces_of_a_payment() {
    for (n_in, n_out, d2, nv) in [(1, 2, true, 3), (2, 2, true, 3), (2, 1, true, 2), (1, 2, false, 2), (3, 2, true, 3)] {
        let keys = Keys::generate(n_in, n_out);
        let o = Opts { reward: false, fee: 2, multi_asset: false, skew: 0 };
        let a = fixture::build_v(&keys, 61, d2, o, 10_080, fixture::PARENT, nv);
        let mode = if d2 { KeyMode::D2 } else { KeyMode::V1 };
        let built = build_payment(&a.fields, &a.fields.context, mode).unwrap();
        let setup = setup_airs(mode, Shape::new(n_in, n_out).unwrap(), nv).unwrap();
        assert_eq!(setup.len(), built.airs.len());
        let prep = |airs: &[openvm_stark_backend::AirRef<SC>]| -> Vec<Option<Vec<F>>> {
            airs.iter()
                .map(|a| openvm_stark_backend::p3_air::BaseAir::<F>::preprocessed_trace(a.as_ref()).map(|t| t.values))
                .collect()
        };
        let (x, y) = (prep(&setup), prep(&built.airs));
        assert!(x.iter().any(Option::is_some));
        assert!(x == y, "{n_in}x{n_out} d2 {d2} note {nv}");
    }
}

/// Present AIRs in proof order (by height, then index).
fn trace_order(vk: &MultiStarkVerifyingKey<SC>, proof: &Proof<SC>) -> Vec<usize> {
    let mut order: Vec<usize> = (0..vk.inner.per_air.len()).filter(|&i| proof.trace_vdata[i].is_some()).collect();
    order.sort_by_key(|&i| (std::cmp::Reverse(proof.trace_vdata[i].as_ref().unwrap().log_height), i));
    order
}

/// Rotated openings of a proof under `vk` (every AIR present), and the columns of AIRs with
/// rotations that have none.
fn rotations(vk: &MultiStarkVerifyingKey<SC>) -> (usize, usize) {
    let mut n = (0, 0);
    for a in &vk.inner.per_air {
        if a.params.need_rot {
            for r in a.rot_columns().concat() {
                if r {
                    n.0 += 1;
                } else {
                    n.1 += 1;
                }
            }
        }
    }
    n
}

/// Per AIR, per opening part (common main, preprocessed, cached mains), per column: read on the
/// row, read on the next row, by any constraint or interaction.
fn column_reads(vk: &MultiStarkVerifyingKey<SC>) -> Vec<Vec<Vec<[bool; 2]>>> {
    use openvm_stark_backend::air_builders::symbolic::{symbolic_variable::Entry, SymbolicExpressionNode};
    vk.inner
        .per_air
        .iter()
        .map(|a| {
            let w = &a.params.width;
            let mut main: Vec<Vec<[bool; 2]>> = w.cached_mains.iter().chain([&w.common_main]).map(|&n| vec![[false; 2]; n]).collect();
            let mut prep = vec![[false; 2]; w.preprocessed.unwrap_or(0)];
            for node in &a.symbolic_constraints.constraints.nodes {
                if let SymbolicExpressionNode::Variable(v) = node {
                    match &v.entry {
                        &Entry::Preprocessed { offset } => prep[v.index][offset] = true,
                        &Entry::Main { part_index, offset } => main[part_index][v.index][offset] = true,
                        _ => {}
                    }
                }
            }
            let common = main.pop().unwrap();
            let mut parts = vec![common];
            if w.preprocessed.is_some() {
                parts.push(prep);
            }
            parts.extend(main);
            parts
        })
        .collect()
}

/// Wire bytes of `proof` now and with encodings not made yet, each from a changed copy of the
/// proof: public values off, query indices off, salts of 10 base field elements, the rows of the
/// shared preprocessed commitment taken from the key, plain openings only for columns read on the
/// row. Rotated openings are sent only where read already; their count is reported.
fn wire_levers(e: &payment_air::Engine, vk: &MultiStarkVerifyingKey<SC>, proof: &Proof<SC>) -> String {
    let hasher = e.config().hasher();
    let queries =
        openvm_stark_backend::verifier::verify_queries(e.config(), vk, proof, &mut e.initial_transcript()).unwrap();
    let wire = |p: &Proof<SC>| pruned_paths::encode(p, hasher, e.config().params().whir.leaf, &queries, None).unwrap().len() as i64;
    let body = |p: &Proof<SC>| {
        let mut s = p.clone();
        let w = &mut s.whir_proof;
        w.initial_round_merkle_proofs.iter_mut().chain(w.codeword_merkle_proofs.iter_mut()).flatten().for_each(Vec::clear);
        s.encode_to_vec().unwrap().len() as i64
    };
    let indices = 3 * queries.iter().map(Vec::len).sum::<usize>() as i64;
    let salts = |p: &Proof<SC>| {
        let mut s = p.clone();
        s.whir_proof.initial_round_salts.iter_mut().flatten().for_each(|v| v.truncate(10));
        s.whir_proof.codeword_salts.iter_mut().flatten().for_each(|v| v.truncate(1));
        body(p) - body(&s)
    };
    let pv_off = |p: &mut Proof<SC>| p.public_values.iter_mut().for_each(Vec::clear);
    let prep_off = |p: &mut Proof<SC>| {
        let w = &mut p.whir_proof;
        if w.initial_round_opened_rows.len() > 1 {
            w.initial_round_opened_rows.remove(1);
            w.initial_round_merkle_proofs.remove(1);
            if w.initial_round_salts.len() > w.initial_round_opened_rows.len() {
                w.initial_round_salts.remove(1);
            }
        }
    };
    let reads = column_reads(vk);
    let order = trace_order(vk, proof);
    // drops the plain openings of columns not read on the row; returns (dropped, parts left alone)
    let trim = |p: &mut Proof<SC>| {
        let mut n = (0usize, 0usize);
        for (t, &air) in order.iter().enumerate() {
            let rot = vk.inner.per_air[air].rot_columns();
            for ((part, cols), rot) in p.batch_constraint_proof.column_openings[t].iter_mut().zip(&reads[air]).zip(&rot) {
                if part.len() != cols.len() + rot.iter().filter(|&&r| r).count() {
                    n.1 += 1;
                    continue;
                }
                let mut kept = Vec::with_capacity(part.len());
                let mut it = part.iter().copied();
                for (c, &r) in cols.iter().zip(rot) {
                    let v = it.next().unwrap();
                    if c[0] {
                        kept.push(v);
                    } else {
                        n.0 += 1;
                    }
                    if r {
                        kept.push(it.next().unwrap());
                    }
                }
                *part = kept;
            }
        }
        n
    };
    let base = wire(proof);
    let delta = |f: &dyn Fn(&mut Proof<SC>)| {
        let mut p = proof.clone();
        f(&mut p);
        base - wire(&p)
    };
    let (plain_n, odd) = trim(&mut proof.clone());
    let plain = delta(&|p| {
        trim(p);
    });
    let (rot_sent, rot_dropped) = rotations(vk);
    let mut all = proof.clone();
    pv_off(&mut all);
    prep_off(&mut all);
    trim(&mut all);
    let all = wire(&all) - indices - salts(&all);
    let widths: Vec<usize> = proof.whir_proof.initial_round_opened_rows.iter().map(|c| c[0][0].len()).collect();
    let openings: usize = proof.batch_constraint_proof.column_openings.iter().flatten().map(Vec::len).sum();
    let prep_openings: usize = order
        .iter()
        .enumerate()
        .filter(|&(_, &air)| vk.inner.per_air[air].preprocessed_data.is_some())
        .map(|(t, _)| proof.batch_constraint_proof.column_openings[t][1].len())
        .sum();
    format!(
        "base {base}; public values off -{}; query indices off -{indices}; salts of 10 -{}; preprocessed rows from the key -{} \
         (widths {widths:?}); rotated openings {rot_sent} sent, {rot_dropped} not read and not sent ({openings} values); \
         plain openings only where read -{plain} ({plain_n} values, {odd} parts skipped); preprocessed column openings \
         {prep_openings} values; all {all} (-{})",
        delta(&pv_off),
        salts(proof),
        delta(&prep_off),
        base - all,
    )
}
/// One shape through the wallet's prover in two processes, as pa2-prover runs it: `PA2_STAGE=keygen`
/// writes the verifying key, the manifest and the compact proving key, then `PA2_STAGE=prove`
/// proves from that cache and verifies through the suite verifier.
#[test]
#[ignore]
fn fold2_shape_prover() {
    use payment_air::prover::Prover;
    let shape = std::env::var("PA2_SHAPE").unwrap_or_else(|_| "8x2".into());
    let stage = std::env::var("PA2_STAGE").unwrap_or_else(|_| "keygen".into());
    let (n_in, n_out) = shape.split_once('x').map(|(i, o)| (i.parse().unwrap(), o.parse().unwrap())).unwrap();
    let dir = std::env::temp_dir().join(format!("pa2-measure-{shape}"));
    let (keys_dir, cache) = (dir.join("keys"), dir.join("cache"));
    let keys = Keys::generate(n_in, n_out);
    let o = Opts { reward: false, fee: 2, multi_asset: false, skew: 0 };
    let a = fixture::build_v(&keys, 61, true, o, 10_080, fixture::PARENT, 3);
    let built = build_payment(&a.fields, &a.fields.context, key_mode()).unwrap();
    if stage == "keygen" {
        let cells: usize = built.traces.iter().map(|(t, _)| t.values.len().max(t.width << 4)).sum();
        eprintln!("{shape}: {} AIRs, {cells} main cells", built.airs.len());
        std::fs::create_dir_all(&keys_dir).unwrap();
        let (_, vk) = payment_air::keygen(&payment_air::engine_for(key_mode(), 20), &built.airs);
        let vk_bytes = encode_vk(&vk);
        std::fs::write(keys_dir.join("vk.bin"), &vk_bytes).unwrap();
        let manifest = format!("note 3\n{n_in} {n_out} {} vk.bin\n", sha3_hex(&vk_bytes));
        std::fs::write(keys_dir.join(MANIFEST), &manifest).unwrap();
    }
    let pin = sha3_hex(&std::fs::read(keys_dir.join(MANIFEST)).unwrap());
    let p = Prover { keys: keys_dir.clone(), manifest_sha3_512: pin.clone(), mode: key_mode(), cache };
    if stage == "keygen" {
        p.proving_key(a.fields.shape(), &built.airs, &mut |_| {}, std::time::Instant::now()).expect("compact key cached");
        return;
    }
    drop(built);
    if let Ok(filter) = std::env::var("PA2_SPANS") {
        use tracing_subscriber::fmt::format::FmtSpan;
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
            .with_span_events(FmtSpan::CLOSE)
            .with_writer(std::io::stderr)
            .init();
    }
    let seed = std::env::var("PA2_SEED").ok().map(|s| s.parse::<u64>().unwrap());
    openvm_stark_backend::zk::protocol::test_hooks::set_mask_seed(seed);
    // a fixed seed proves a fixed witness: the first seeded run stores its input
    let input = match (seed, std::fs::read(dir.join("input.bin"))) {
        (Some(_), Ok(input)) => input,
        _ => {
            let input = fixture::encode(&a.fields);
            if seed.is_some() {
                std::fs::write(dir.join("input.bin"), &input).unwrap();
            }
            input
        }
    };
    let a_fields = payment_air::payment::parse_transport_input(&input).expect("stored input parses");
    let a = fixture::Fixture { fields: a_fields, ..a };
    let mut phases = vec![];
    let bytes = p.prove(&input, &a.fields.context, &mut |e| phases.push((e.phase, e.elapsed_s))).expect("proves");
    let at = |name: &str| phases.iter().find(|(p, _)| *p == name).map(|(_, s)| *s).unwrap();
    let hwm = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("VmHWM")).map(|l| l.split_whitespace().collect::<Vec<_>>().join(" ")))
        .unwrap_or_default();
    let s = SuiteVerifier::load(&keys_dir, &pin, key_mode()).expect("suite loads");
    let t = std::time::Instant::now();
    s.verify(&a.fields.statement, &bytes, &a.fields.context).expect("the payment verifies");
    eprintln!(
        "{shape} {PARAMS_ID} v3 through the prover: {} bytes, key load {:.1} s, prove {:.1} s, self-check {:.2} s, \
         verify from bytes {:.2} s, {hwm}",
        bytes.len(),
        at("prove"),
        at("verify") - at("prove"),
        at("done") - at("verify"),
        t.elapsed().as_secs_f64(),
    );
    let inner = &s.shape(Shape::new(n_in, n_out).unwrap()).unwrap().inner;
    if let Some(seed) = seed {
        use sha3::Digest;
        let hex = |b: &[u8]| -> String { sha3::Sha3_256::digest(b).iter().map(|b| format!("{b:02x}")).collect() };
        eprintln!("{shape} seed {seed} proof sha3-256 {}", hex(&bytes));
        if inner.encoding == Encoding::Dense {
            use openvm_stark_backend::dense_wire::{expand, Layout};
            let pruned = expand(&bytes, Layout::P24_D10, inner.prep.is_some(), wire::MAX_PROOF_BYTES).unwrap();
            eprintln!("{shape} seed {seed} pruned form {} bytes, sha3-256 {}", pruned.len(), hex(&pruned));
        }
    }
    let vk = &inner.vk;
    let (sent, dropped) = rotations(vk);
    eprintln!("{shape} rotated openings: {sent} sent, {dropped} not read on the next row and not sent");
    {
        use openvm_stark_backend::soundness::pq::{PqEstimate, PqTarget};
        let est = PqEstimate::estimate_for_vk(vk, openvm_stark_sdk::config::pq::p24_hash_spec(), PqTarget::QROM_128);
        let queries: Vec<usize> = vk.inner.params.whir.rounds.iter().map(|r| r.num_queries).collect();
        eprintln!(
            "{shape} {:?}, queries {queries:?}, final 2^{}, rbr {:.2}, security {:.2}, target met {}",
            vk.inner.params.whir.proximity,
            vk.inner.params.log_final_poly_len(),
            est.rbr_bits,
            est.security_bits,
            est.meets_target()
        );
    }
    if std::env::var_os("PA2_KEEP").is_none() {
        std::fs::remove_dir_all(&dir).ok();
    }
}
/// Byte budget of one shape on the wire (`PA2_SHAPE`, default 1x2, key mode from `PA2_MODE`):
/// every part of the encoding by its exact size, and per Merkle tree the hashes a verifier does
/// with one path per query against one walk over the union of the paths.
#[test]
#[ignore]
fn wire_budget() {
    use openvm_stark_backend::codec::EncodableConfig;
    let shape = std::env::var("PA2_SHAPE").unwrap_or_else(|_| "1x2".into());
    let (n_in, n_out) = shape.split_once('x').map(|(i, o)| (i.parse().unwrap(), o.parse().unwrap())).unwrap();
    let e = engine(20);
    let keys = Keys::generate(n_in, n_out);
    let o = Opts { reward: false, fee: 2, multi_asset: false, skew: 0 };
    let a = fixture::build_v(&keys, 61, true, o, 10_080, fixture::PARENT, 3);
    let built = build_payment(&a.fields, &a.fields.context, key_mode()).unwrap();
    let (pk, vk) = payment_air::keygen(&e, &built.airs);
    let d_pk = e.device().transport_pk_to_device(&pk);
    drop(pk);
    let airs = built.airs.clone();
    let ctx = ProvingContext::new(built.traces.into_iter().map(|(t, pv)| AirProvingContext::simple(t, pv)).enumerate().collect());
    let proof = e.prove(&d_pk, ctx).expect("proves");
    drop(d_pk);
    let prep = wire::prep_tree(&e, &vk, &airs).unwrap();
    let pruned = wire::encode(&e, &vk, &proof, prep.as_ref(), Encoding::Pruned).unwrap();
    let dense = wire::encode(&e, &vk, &proof, prep.as_ref(), Encoding::Dense).unwrap();
    let total = pruned.len();
    let queries =
        openvm_stark_backend::verifier::verify_queries(e.config(), &vk, &proof, &mut e.initial_transcript()).unwrap();
    let sibs = pruned_paths::sent_siblings(&proof, e.config().hasher(), e.config().params().whir.leaf, &queries, prep.is_some()).unwrap();

    let packed = |n: usize| (31 * n).div_ceil(8);
    let enc = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut v = vec![];
        f(&mut v);
        v.len()
    };
    let mut rows: Vec<(String, usize)> = vec![];
    let n_airs = proof.trace_vdata.len();
    let present = proof.trace_vdata.iter().flatten().count();
    rows.push(("header: version, main commit, AIR bitmap, heights".into(), 4 + 64 + 4 + n_airs.div_ceil(8) + 8 * present + 4));
    rows.push(("gkr (plain part under zk)".into(), proof.gkr_proof.encode_to_vec().unwrap().len()));

    let b = &proof.batch_constraint_proof;
    let order = trace_order(&vk, &proof);
    let mut col = b.column_openings.clone();
    if prep.is_some() {
        for (parts, &air) in col.iter_mut().zip(&order) {
            if vk.inner.per_air[air].preprocessed_data.is_some() {
                parts[1].clear();
            }
        }
    }
    let col_vals: usize = col.iter().flatten().map(Vec::len).sum();
    let col_bytes = enc(&|w| {
        for parts in &col {
            parts.len().encode(w).unwrap();
            for p in parts {
                SC::encode_extension_field_slice(p, w).unwrap();
            }
        }
    });
    let col_payload: usize = col.iter().flatten().map(|p| packed(10 * p.len())).sum();
    let batch_all = enc(&|w| {
        let mut c = b.clone();
        c.column_openings = col.clone();
        c.encode(w).unwrap()
    });
    rows.push((format!("batch: column openings ({col_vals} values) payload"), col_payload));
    rows.push(("batch: column opening length words and padding".into(), col_bytes - col_payload));
    rows.push((
        format!(
            "batch: sums per AIR, univariate ({}), {} rounds x {}",
            b.univariate_round_coeffs.len(),
            b.sumcheck_round_polys.len(),
            b.sumcheck_round_polys.first().map_or(0, Vec::len)
        ),
        batch_all - col_bytes,
    ));
    let s = &proof.stacking_proof;
    rows.push((
        format!(
            "stacking: univariate ({}), {} rounds, openings ({})",
            s.univariate_round_coeffs.len(),
            s.sumcheck_round_polys.len(),
            s.stacking_openings.iter().map(Vec::len).sum::<usize>()
        ),
        s.encode_to_vec().unwrap().len(),
    ));

    let w = &proof.whir_proof;
    let mut wp = w.clone();
    wp.initial_round_merkle_proofs.iter_mut().chain(wp.codeword_merkle_proofs.iter_mut()).flatten().for_each(Vec::clear);
    if prep.is_some() {
        wp.initial_round_opened_rows[1].iter_mut().flatten().for_each(Vec::clear);
    }
    let whir_body = wp.encode_to_vec().unwrap().len();
    let mut whir_parts = 0;
    let mut push = |rows: &mut Vec<(String, usize)>, name: String, n: usize| {
        whir_parts += n;
        rows.push((name, n));
    };
    push(&mut rows, format!("whir: sumcheck ({} rounds)", w.whir_sumcheck_polys.len()), packed(20 * w.whir_sumcheck_polys.len()));
    push(&mut rows, format!("whir: commits ({})", w.codeword_commits.len()), packed(16 * w.codeword_commits.len()));
    push(&mut rows, "whir: ood values".into(), packed(10 * w.ood_values.len()));
    let mut row_payload = 0;
    let mut row_ideal = 0;
    for (c, commit) in wp.initial_round_opened_rows.iter().enumerate() {
        for q in commit {
            for r in q {
                row_payload += packed(r.len());
                row_ideal += r.len();
            }
        }
        let _ = c;
    }
    push(&mut rows, format!("whir: round 0 rows ({} queries)", queries[0].len()), row_payload);
    let mut v_payload = 0;
    for r in &w.codeword_opened_values {
        for q in r {
            v_payload += packed(10 * q.len());
        }
    }
    push(&mut rows, "whir: rounds 1.. opened values".into(), v_payload);
    push(&mut rows, format!("whir: final polynomial ({})", w.final_poly.len()), packed(10 * w.final_poly.len()));
    let salt_payload: usize = w.initial_round_salts.iter().flatten().map(|s| packed(s.len())).sum::<usize>()
        + w.codeword_salts.iter().flatten().map(|s| packed(10 * s.len())).sum::<usize>();
    push(&mut rows, "whir: salts".into(), salt_payload);
    rows.push(("whir: pow words, counts, widths, depths".into(), whir_body - whir_parts));

    let zk = &proof.zk;
    let rounds: usize = zk.gkr_steps.iter().map(|s| s.round_polys.len()).sum();
    let zk_round_vals: usize = zk.gkr_steps.iter().flat_map(|s| &s.round_polys).map(Vec::len).sum();
    let zk_bytes = zk.encode_to_vec().unwrap().len();
    rows.push((
        format!("zk gkr: {} layers, {rounds} rounds, {zk_round_vals} round values", zk.gkr_steps.len()),
        zk.gkr_steps.iter().flat_map(|s| &s.round_polys).map(|r| packed(10 * r.len())).sum(),
    ));
    rows.push(("zk gkr: claims, mask sums and evaluations, length words, batch and stack masks".into(), zk_bytes - rows.last().unwrap().1));

    let names: Vec<String> = (0..w.initial_round_merkle_proofs.len())
        .filter(|&c| !(prep.is_some() && c == 1))
        .map(|c| format!("round 0 tree {c}"))
        .chain((1..=w.codeword_merkle_proofs.len()).map(|r| format!("round {r} tree")))
        .collect();
    let depths: Vec<usize> = (0..w.initial_round_merkle_proofs.len())
        .filter(|&c| !(prep.is_some() && c == 1))
        .map(|c| w.initial_round_merkle_proofs[c][0].len())
        .chain(w.codeword_merkle_proofs.iter().map(|r| r[0].len()))
        .collect();
    let rounds_of: Vec<usize> = (0..w.initial_round_merkle_proofs.len())
        .filter(|&c| !(prep.is_some() && c == 1))
        .map(|_| 0)
        .chain(1..=w.codeword_merkle_proofs.len())
        .collect();
    let mut hashing = vec![];
    for (((name, &n), &d), &r) in names.iter().zip(&sibs).zip(&depths).zip(&rounds_of) {
        rows.push((format!("siblings: {name} ({n} of depth {d})"), 8 + packed(16 * n)));
        let q = &queries[r];
        let mut at: std::collections::BTreeSet<u64> = q.iter().copied().collect();
        let distinct = at.len();
        let mut union = 0;
        for _ in 0..d {
            at = at.iter().map(|i| i >> 1).collect();
            union += at.len();
        }
        hashing.push(format!(
            "{name}: {} queries ({distinct} distinct), depth {d}, sent {n}, compressions per path {} vs union {union} (-{:.1}%)",
            q.len(),
            q.len() * d,
            100.0 * (1.0 - union as f64 / (q.len() * d) as f64)
        ));
    }
    let sum: usize = rows.iter().map(|r| r.1).sum();
    eprintln!("{shape} budget ({total} bytes on the wire, parts sum {sum}, rows of base elements {row_ideal}):");
    for (name, n) in &rows {
        eprintln!("  {n:>9}  {:>5.2}%  {name}", 100.0 * *n as f64 / total as f64);
    }
    for h in hashing {
        eprintln!("  hashing {h}");
    }
    eprintln!("{shape} dense form: {} bytes ({:+} against the pruned form)", dense.len(), dense.len() as i64 - total as i64);
    use openvm_stark_backend::dense_wire::{compress, expand, sections, Layout};
    let l = Layout::P24_D10;
    let t = std::time::Instant::now();
    let back = expand(&dense, l, prep.is_some(), wire::MAX_PROOF_BYTES).unwrap();
    let te = t.elapsed();
    let t = std::time::Instant::now();
    assert_eq!(compress(&back, l, prep.is_some()).unwrap(), dense);
    eprintln!("{shape} dense form: expand {te:.2?}, compress {:.2?}", t.elapsed());
    for (name, range) in sections(&dense, l, prep.is_some()).unwrap() {
        eprintln!("  dense {:>9}  {name}", range.len());
    }
}

/// The dense form of suite pa2-d2n-pqzk: it expands to exactly the pruned bytes and back, it is
/// smaller, and a changed bit in any part, a swapped or replaced sibling, and the pruned form
/// are refused by the D2N verifier.
#[test]
fn dense_form_round_trip_and_refusals() {
    use openvm_stark_backend::{
        codec::{decode_packed31, encode_packed31},
        dense_wire::{compress, expand, sections, Layout},
    };
    use payment_air::payment::PaymentVerifier;
    let keys = Keys::generate(1, 2);
    let o = Opts { reward: false, fee: 2, multi_asset: false, skew: 0 };
    let a = fixture::build_v(&keys, 61, true, o, 10_080, fixture::PARENT, 3);
    let built = build_payment(&a.fields, &a.fields.context, KeyMode::D2N).unwrap();
    let v = PaymentVerifier::new(engine(20), &built);
    assert_eq!(v.inner.encoding, Encoding::Dense);
    let proof = payment_air::prove_raw(&engine(20), built.airs, built.traces).unwrap();
    let (e, vk, prep) = (&v.inner.engine, &v.inner.vk, v.inner.prep.as_ref());
    let (st, ctx) = (&a.fields.statement, &a.fields.context);

    let dense = v.encode(&proof).unwrap();
    let pruned = wire::encode(e, vk, &proof, prep, Encoding::Pruned).unwrap();
    let l = Layout::P24_D10;
    assert_eq!(expand(&dense, l, prep.is_some(), wire::MAX_PROOF_BYTES).unwrap(), pruned);
    assert!(expand(&dense, l, prep.is_some(), pruned.len() - 1).is_err(), "output above the limit");
    assert_eq!(compress(&pruned, l, prep.is_some()).unwrap(), dense);
    assert!(dense.len() < pruned.len());
    eprintln!("1x2 d2n: dense {} bytes, pruned {} bytes", dense.len(), pruned.len());
    v.verify_bytes(&dense, st, ctx).expect("dense form verifies");
    assert!(v.verify_bytes(&pruned, st, ctx).is_err(), "the pruned form under D2N");
    assert!(expand(&pruned, l, prep.is_some(), wire::MAX_PROOF_BYTES).is_err());
    assert!(compress(&dense, l, prep.is_some()).is_err());
    assert!(expand(&dense, l, prep.is_none(), wire::MAX_PROOF_BYTES).is_err(), "layout without the preprocessed tree");

    // one flipped bit at the start, the middle and the end of every part, and in every byte of
    // the version word and the length words
    let parts = sections(&dense, l, prep.is_some()).unwrap();
    let mut at: Vec<(usize, &str)> = vec![];
    for (name, r) in &parts {
        if *name == "version word" || *name == "length words" {
            at.extend(r.clone().map(|i| (i, *name)));
        } else {
            at.extend([r.start, (r.start + r.end) / 2, r.end - 1].map(|i| (i, *name)));
        }
    }
    eprintln!("dense parts: {:?}", parts.iter().map(|(n, r)| (*n, r.len())).collect::<Vec<_>>());
    for (k, &(i, name)) in at.iter().enumerate() {
        let mut b = dense.clone();
        b[i] ^= 1 << (k % 8);
        assert!(v.verify_bytes(&b, st, ctx).is_err(), "bit {} of byte {i} ({name})", k % 8);
    }
    assert!(v.verify_bytes(&dense[..dense.len() - 1], st, ctx).is_err());
    let mut longer = dense.clone();
    longer.push(0);
    assert!(v.verify_bytes(&longer, st, ctx).is_err());

    // siblings: the last two trees end the pruned bytes, each as depth, count, digest run
    let queries =
        openvm_stark_backend::verifier::verify_queries(e.config(), vk, &proof, &mut e.initial_transcript()).unwrap();
    let sent = pruned_paths::sent_siblings(&proof, e.config().hasher(), e.config().params().whir.leaf, &queries, prep.is_some()).unwrap();
    let run = |n: usize| (31 * 16 * n).div_ceil(8);
    let (n1, n0) = (sent[sent.len() - 1], sent[sent.len() - 2]);
    let last = pruned.len() - run(n1);
    let prev = last - 8 - run(n0);
    let digests = |at: usize, n: usize| decode_packed31(&mut &pruned[at..at + run(n)], 16 * n, 0x7800_0001).unwrap();
    let rebuilt = |d1: &[u32], d0: &[u32]| {
        let mut b = pruned[..prev].to_vec();
        encode_packed31(d0.iter().copied(), &mut b).unwrap();
        b.extend_from_slice(&pruned[prev + run(n0)..last]);
        encode_packed31(d1.iter().copied(), &mut b).unwrap();
        assert_eq!(b.len(), pruned.len());
        compress(&b, l, prep.is_some()).unwrap()
    };
    let (d1, d0) = (digests(last, n1), digests(prev, n0));
    assert_eq!(rebuilt(&d1, &d0), dense);
    let mut swapped = d1.clone();
    for j in 0..16 {
        swapped.swap(j, 16 + j);
    }
    assert!(v.verify_bytes(&rebuilt(&swapped, &d0), st, ctx).is_err(), "two siblings swapped");
    let mut replaced = d1.clone();
    replaced[..16].copy_from_slice(&d0[..16]);
    assert!(v.verify_bytes(&rebuilt(&replaced, &d0), st, ctx).is_err(), "a sibling of another tree");
}
