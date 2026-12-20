//! The batch shapes of payment suite 4 (`pa2-d2g-pqzk`, 1x4, 1x8 and 2x8 next to suite 3's
//! shapes): a payment of each shape proves and verifies from its bytes under a pinned manifest,
//! and is refused for another statement, under another shape's key and with a flipped byte; a
//! payment whose values do not balance never verifies.
#![cfg(feature = "pqzk")]
#[path = "common/fixture.rs"]
mod fixture;

use std::panic::{catch_unwind, AssertUnwindSafe};

use fixture::{build_v, Keys, Opts, PARENT};
use payment_air::{
    engine_for,
    payment::{build_payment, KeyMode, Shape},
    prove_raw,
    suite::{encode_vk, read_suite_manifest, sha3_hex, SuiteVerifier, MANIFEST},
};

/// The batch shapes and their stacked heights, as the suite 4 packages export them.
const BATCH: [(usize, usize, usize); 3] = [(1, 4, 20), (1, 8, 20), (2, 8, 20)];

fn opts(skew: u64) -> Opts {
    Opts { reward: false, fee: 2, multi_asset: false, skew }
}

#[test]
fn batch_shapes_prove_verify_and_refuse() {
    let mode = KeyMode::D2G;
    let dir = std::env::temp_dir().join(format!("pa2-batch-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut manifest = String::from("note 3\n");
    let mut cases = vec![];
    for (k, (n_in, n_out, h)) in BATCH.into_iter().enumerate() {
        let keys = Keys::generate(n_in, n_out);
        let a = build_v(&keys, 90 + k as u64, true, opts(0), 10_080, PARENT, 3);
        let b = build_v(&keys, 95 + k as u64, true, opts(0), 10_080, PARENT, 3);
        let built = build_payment(&a.fields, &a.fields.context, mode).unwrap_or_else(|e| panic!("{n_in}x{n_out}: {e}"));
        let e = engine_for(mode, h);
        let (_, vk) = payment_air::keygen(&e, &built.airs);
        let bytes = encode_vk(&vk);
        let name = format!("vk_{n_in}x{n_out}.bin");
        std::fs::write(dir.join(&name), &bytes).unwrap();
        manifest.push_str(&format!("{n_in} {n_out} {} {name}\n", sha3_hex(&bytes)));
        let proof = prove_raw(&e, built.airs, built.traces).unwrap_or_else(|e| panic!("{n_in}x{n_out}: {e}"));
        cases.push((Shape::new(n_in, n_out).unwrap(), a, b, proof));
    }
    std::fs::write(dir.join(MANIFEST), &manifest).unwrap();
    let pin = sha3_hex(manifest.as_bytes());
    let m = read_suite_manifest(&dir, &pin).unwrap();
    assert_eq!(m.entries.iter().map(|(s, _, _)| (s.n_in, s.n_out)).collect::<Vec<_>>(), [(1, 4), (1, 8), (2, 8)]);
    let s = SuiteVerifier::load(&dir, &pin, mode).expect("suite loads");

    let mut wire = vec![];
    for (shape, a, b, proof) in &cases {
        let name = format!("{}x{}", shape.n_in, shape.n_out);
        let bytes = s.shape(*shape).unwrap().encode(proof).unwrap();
        s.verify(&a.fields.statement, &bytes, &a.fields.context).unwrap_or_else(|e| panic!("{name}: a valid payment verifies: {e}"));
        assert!(s.verify(&b.fields.statement, &bytes, &b.fields.context).is_err(), "{name}: bound to its statement");
        let mut ctx = a.fields.context.clone();
        ctx.parent_height += 1;
        assert!(s.verify(&a.fields.statement, &bytes, &ctx).is_err(), "{name}: bound to its context");
        for at in [4, bytes.len() / 3, bytes.len() / 2, bytes.len() - 2] {
            let mut bad = bytes.clone();
            bad[at] ^= 1;
            assert!(s.verify(&a.fields.statement, &bad, &a.fields.context).is_err(), "{name}: flipped byte {at}");
        }
        assert!(s.verify(&a.fields.statement, &bytes[..bytes.len() - 1], &a.fields.context).is_err(), "{name}: cut short");
        eprintln!("{name}: {} bytes", bytes.len());
        wire.push(bytes);
    }
    // A proof of one batch shape is no proof of another: 1x8 and 2x8 statements share the
    // output count, 1x4 and 1x8 the input count.
    let (st_18, ctx_18) = (&cases[1].1.fields.statement, &cases[1].1.fields.context);
    assert!(s.verify(st_18, &wire[2], ctx_18).is_err(), "2x8 proof for a 1x8 statement");
    assert!(s.verify(st_18, &wire[0], ctx_18).is_err(), "1x4 proof for a 1x8 statement");
    // A shape outside the manifest is refused before any proof is read.
    let other = build_v(&Keys::generate(1, 2), 99, true, opts(0), 10_080, PARENT, 3);
    assert!(s.verify(&other.fields.statement, &wire[0], &other.fields.context).unwrap_err().contains("no pinned key"));

    // Values that do not balance: no proof that verifies, whatever the prover does.
    let (n_in, n_out, h) = BATCH[0];
    let skewed = build_v(&Keys::generate(n_in, n_out), 98, true, opts(1), 10_080, PARENT, 3);
    let attempt = catch_unwind(AssertUnwindSafe(|| {
        let built = build_payment(&skewed.fields, &skewed.fields.context, mode)?;
        let proof = prove_raw(&engine_for(mode, h), built.airs, built.traces).map_err(|e| e.to_string())?;
        let bytes = s.shape(Shape::new(n_in, n_out).unwrap())?.encode(&proof)?;
        s.verify(&skewed.fields.statement, &bytes, &skewed.fields.context)
    }));
    assert!(!matches!(attempt, Ok(Ok(()))), "an unbalanced 1x4 payment verified");
    std::fs::remove_dir_all(&dir).ok();
}
