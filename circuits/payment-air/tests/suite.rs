//! Node-side suite verifier: pinned per-shape keys from a manifest, byte-level verification.
#[path = "common/fixture.rs"]
mod fixture;

use fixture::{build, build_v, encode, Keys, Opts, PARENT};
use payment_air::{
    engine,
    payment::{build_payment, KeyMode, Shape, DEV_MATURITY},
    prove_raw,
    prover::Prover,
    suite::{decode_vk, encode_vk, note_line, read_suite_manifest, sha3_hex, SuiteVerifier, MANIFEST},
};

#[test]
fn pinned_suite_verifies_and_refuses() {
    let dir = std::env::temp_dir().join(format!("pa2-suite-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let keys = Keys::generate(1, 2);
    let o = Opts { reward: false, fee: 2, multi_asset: false, skew: 0 };
    let a = build(&keys, 51, true, o);
    let b = build(&keys, 52, true, o);
    let built = build_payment(&a.fields, &a.fields.context, KeyMode::D2).unwrap();
    let (_, vk) = payment_air::keygen(&engine(20), &built.airs);
    let bytes = encode_vk(&vk);
    std::fs::write(dir.join("vk_1x2.bin"), &bytes).unwrap();
    let manifest = format!("1 2 {} vk_1x2.bin\n", sha3_hex(&bytes));
    std::fs::write(dir.join(MANIFEST), &manifest).unwrap();
    let pin = sha3_hex(manifest.as_bytes());
    assert!(SuiteVerifier::load(&dir, &"0".repeat(128), KeyMode::D2).is_err(), "wrong manifest pin");
    let s = SuiteVerifier::load(&dir, &pin, KeyMode::D2).expect("suite loads");
    let proof = prove_raw(&engine(20), built.airs, built.traces).unwrap();
    let proof = s.shape(Shape::new(1, 2).unwrap()).unwrap().encode(&proof).unwrap();
    s.verify(&a.fields.statement, &proof, &a.fields.context).expect("valid payment verifies");
    assert!(s.verify(&b.fields.statement, &proof, &b.fields.context).is_err(), "proof bound to its statement");
    let mut bad = proof.clone();
    let k = bad.len() / 2;
    bad[k] ^= 1;
    assert!(s.verify(&a.fields.statement, &bad, &a.fields.context).is_err(), "tampered proof");
    let c = build(&Keys::generate(2, 2), 53, true, o);
    assert!(s.verify(&c.fields.statement, &proof, &c.fields.context).unwrap_err().contains("no pinned key"), "shape outside the manifest");
    // a key file that differs from its manifest digest
    std::fs::write(dir.join("vk_1x2.bin"), &bytes[..bytes.len() - 1]).unwrap();
    assert!(SuiteVerifier::load(&dir, &pin, KeyMode::D2).is_err());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn shape_key_sets_stacked_height() {
    // a suite may size each shape: the shape's key carries its stacked height, which must be one
    // of the build's presets
    let dir = std::env::temp_dir().join(format!("pa2-suite-h-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let keys = Keys::generate(1, 2);
    let o = Opts { reward: false, fee: 2, multi_asset: false, skew: 0 };
    let a = build(&keys, 54, true, o);
    let built = build_payment(&a.fields, &a.fields.context, KeyMode::D2).unwrap();
    let (_, vk) = payment_air::keygen(&engine(19), &built.airs);
    assert_eq!(payment_air::stacked_height_of(&vk, KeyMode::D2), Ok(19));
    let mut off = vk.clone();
    off.inner.params.max_constraint_degree += 1;
    assert!(payment_air::stacked_height_of(&off, KeyMode::D2).is_err(), "parameters other than the preset");
    let bytes = encode_vk(&vk);
    assert!(decode_vk(&bytes).is_ok());
    let mut long = bytes.clone();
    long.push(0);
    assert!(decode_vk(&long).is_err(), "a byte after the key");
    long.extend([1, 0]);
    assert!(decode_vk(&long).is_err(), "bytes after the key");
    std::fs::write(dir.join("vk_1x2.bin"), &bytes).unwrap();
    let manifest = format!("1 2 {} vk_1x2.bin\n", sha3_hex(&bytes));
    std::fs::write(dir.join(MANIFEST), &manifest).unwrap();
    let s = SuiteVerifier::load(&dir, &sha3_hex(manifest.as_bytes()), KeyMode::D2).expect("suite loads");
    let proof = prove_raw(&engine(19), built.airs, built.traces).unwrap();
    let proof = s.shape(Shape::new(1, 2).unwrap()).unwrap().encode(&proof).unwrap();
    s.verify(&a.fields.statement, &proof, &a.fields.context).expect("valid payment verifies");
    let mut bad = proof.clone();
    let k = bad.len() / 3;
    bad[k] ^= 1;
    assert!(s.verify(&a.fields.statement, &bad, &a.fields.context).is_err(), "tampered proof");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn manifest_note_line() {
    // the `note 3` line: once, after the maturity line and before the shapes; no line is version 2
    let dir = std::env::temp_dir().join(format!("pa2-manifest-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let read = |text: &str| {
        std::fs::write(dir.join(MANIFEST), text).unwrap();
        read_suite_manifest(&dir, &sha3_hex(text.as_bytes()))
    };
    let shape = format!("1 2 {} vk_1x2.bin\n", "ab".repeat(64));
    let m = read(&shape).unwrap();
    assert_eq!((m.maturity, m.note_version, m.entries.len()), (DEV_MATURITY, 2, 1));
    let m = read(&format!("note 3\n{shape}")).unwrap();
    assert_eq!((m.maturity, m.note_version), (DEV_MATURITY, 3));
    let m = read(&format!("maturity 20160\nnote 3\n{shape}{shape}")).unwrap();
    assert_eq!((m.maturity, m.note_version, m.entries.len()), (20_160, 3, 2));
    for bad in [
        format!("note 2\n{shape}"),
        format!("note 4\n{shape}"),
        format!("note 03\n{shape}"),
        format!("note 3 x\n{shape}"),
        format!("note\n{shape}"),
        format!("note 3\nnote 3\n{shape}"),
        format!("{shape}note 3\n"),
        format!("note 3\nmaturity 20160\n{shape}"),
        "note 3\n".to_string(),
    ] {
        assert!(read(&bad).is_err(), "{bad:?}");
    }
    assert_eq!((note_line(2), note_line(3).as_deref()), (None, Some("note 3\n")));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn pinned_suite_of_note_version_3() {
    // a d2 suite whose manifest says `note 3`: the wallet prover and the node verifier both take
    // the note version from the pinned manifest
    let root = std::env::temp_dir().join(format!("pa2-suite-v3-{}", std::process::id()));
    let (dir, cache) = (root.join("keys"), root.join("cache"));
    std::fs::create_dir_all(&dir).unwrap();
    let keys = Keys::generate(1, 2);
    let o = Opts { reward: false, fee: 2, multi_asset: false, skew: 0 };
    let a = build_v(&keys, 54, true, o, DEV_MATURITY, PARENT, 3);
    let built = build_payment(&a.fields, &a.fields.context, KeyMode::D2).unwrap();
    assert_eq!(built.note_version, 3);
    let (_, vk) = payment_air::keygen(&engine(20), &built.airs);
    drop(built);
    let bytes = encode_vk(&vk);
    std::fs::write(dir.join("vk_1x2.bin"), &bytes).unwrap();
    let line = format!("1 2 {} vk_1x2.bin\n", sha3_hex(&bytes));
    let manifest = format!("note 3\n{line}");
    std::fs::write(dir.join(MANIFEST), &manifest).unwrap();
    let pin = sha3_hex(manifest.as_bytes());
    let s = SuiteVerifier::load(&dir, &pin, KeyMode::D2).expect("suite loads");
    assert_eq!(s.note_version, 3);
    let p = Prover { keys: dir.clone(), manifest_sha3_512: pin.clone(), mode: KeyMode::D2, cache };
    let proof = p.prove(&encode(&a.fields), &a.fields.context, &mut |_| {}).expect("the prover proves version 3 notes");
    s.verify(&a.fields.statement, &proof, &a.fields.context).expect("valid payment verifies");
    // the prover of this suite refuses an input with version 2 openings
    let b = build(&keys, 55, true, o);
    let refused = p.prove(&encode(&b.fields), &b.fields.context, &mut |_| {}).unwrap_err();
    assert!(refused.contains("version 3"), "{refused}");
    assert!(s.verify(&b.fields.statement, &proof, &b.fields.context).is_err());
    // the same key file under a manifest without the line is a version 2 suite: it takes neither
    std::fs::write(dir.join(MANIFEST), &line).unwrap();
    if let Ok(s2) = SuiteVerifier::load(&dir, &sha3_hex(line.as_bytes()), KeyMode::D2) {
        assert_eq!(s2.note_version, 2);
        assert!(s2.verify(&a.fields.statement, &proof, &a.fields.context).is_err());
    }
    std::fs::remove_dir_all(&root).ok();
}

#[cfg(feature = "pqzk")]
#[test]
fn cached_commitments_are_checked_and_rebuilt() {
    let dir = std::env::temp_dir().join(format!("pa2-cache-{}", std::process::id()));
    let cache = dir.join("cache");
    std::fs::create_dir_all(&dir).unwrap();
    let keys = Keys::generate(1, 2);
    let o = Opts { reward: false, fee: 2, multi_asset: false, skew: 0 };
    let a = build(&keys, 61, true, o);
    let built = build_payment(&a.fields, &a.fields.context, KeyMode::D2).unwrap();
    let (_, vk) = payment_air::keygen(&engine(20), &built.airs);
    let bytes = encode_vk(&vk);
    std::fs::write(dir.join("vk_1x2.bin"), &bytes).unwrap();
    let manifest = format!("1 2 {} vk_1x2.bin\n", sha3_hex(&bytes));
    std::fs::write(dir.join(MANIFEST), &manifest).unwrap();
    let pin = sha3_hex(manifest.as_bytes());
    let file = cache.join(format!("pa2-{}", &pin[..32])).join("prep_1x2.bin");
    let proof = prove_raw(&engine(20), built.airs, built.traces).unwrap();

    let load = || SuiteVerifier::load_cached(&dir, &pin, KeyMode::D2, Some(&cache)).expect("suite loads");
    let s = load();
    assert!(!file.exists(), "nothing is built before a shape is used");
    let wire = s.shape(Shape::new(1, 2).unwrap()).unwrap().encode(&proof).unwrap();
    s.verify(&a.fields.statement, &wire, &a.fields.context).expect("verifies, cache written");
    let written = std::fs::read(&file).expect("cache file");
    drop(s);
    load().verify(&a.fields.statement, &wire, &a.fields.context).expect("verifies from the cache");

    // the file changes under a loaded verifier: the tree is rebuilt and the proof checked again
    #[cfg(unix)]
    {
        let s = load();
        s.verify(&a.fields.statement, &wire, &a.fields.context).expect("verifies from the cache");
        // a wrong proof alone leaves the tree as it is
        let mut wrong = wire.clone();
        let at = wrong.len() / 2;
        wrong[at] ^= 1;
        assert!(s.verify(&a.fields.statement, &wrong, &a.fields.context).is_err());
        assert!(!s.shape(Shape::new(1, 2).unwrap()).unwrap().prep_rebuilt(), "an intact file is kept");
        let mut bad = written.clone();
        bad[written.len() / 4..written.len() * 3 / 4].iter_mut().for_each(|b| *b ^= 0x55);
        let mut f = std::fs::OpenOptions::new().write(true).open(&file).unwrap();
        std::io::Write::write_all(&mut f, &bad).unwrap();
        drop(f);
        s.verify(&a.fields.statement, &wire, &a.fields.context).expect("verifies with a rebuilt tree");
        assert!(s.shape(Shape::new(1, 2).unwrap()).unwrap().prep_rebuilt());
        s.verify(&a.fields.statement, &wire, &a.fields.context).expect("and keeps it");
        drop(s);
        std::fs::write(&file, &written).unwrap();
    }

    // a damaged file and a file of another key are rebuilt, then verify again
    let mut bad = written.clone();
    bad[written.len() / 3] ^= 1;
    std::fs::write(&file, &bad).unwrap();
    load().verify(&a.fields.statement, &wire, &a.fields.context).expect("verifies after a rebuild");
    assert_eq!(std::fs::read(&file).unwrap(), written, "rebuilt as before");
    let o1 = build(&Keys::generate(1, 1), 62, true, o);
    let other = build_payment(&o1.fields, &o1.fields.context, KeyMode::D2).unwrap();
    let (_, other_vk) = payment_air::keygen(&engine(20), &other.airs);
    let elsewhere = dir.join("other.bin");
    let other_prep = payment_air::wire::prep_tree(&engine(20), &other_vk, &other.airs).unwrap().unwrap();
    payment_air::prep_cache::write(&other_prep, &elsewhere).unwrap();
    assert!(payment_air::prep_cache::read(&engine(20), &vk, &elsewhere).is_err(), "a tree of another key");
    std::fs::copy(&elsewhere, &file).unwrap();
    load().verify(&a.fields.statement, &wire, &a.fields.context).expect("verifies after a rebuild");
    assert_eq!(std::fs::read(&file).unwrap(), written);
    std::fs::remove_dir_all(&dir).ok();
}

/// Suite `pa2-d2g-pqzk` with keys for 1x1 and 1x2: each shape verifies the
/// proofs of the Keccak GKR circuit only, and the launch suite keeps verifying its own proofs.
#[cfg(feature = "pqzk")]
#[test]
fn gkr_suite_verifies_each_shape_with_its_circuit() {
    use payment_air::{engine_for, payment::PaymentVerifier};

    let dir = std::env::temp_dir().join(format!("pa2-gkr-suite-{}", std::process::id()));
    let launch = dir.join("d2");
    std::fs::create_dir_all(&launch).unwrap();
    assert_eq!(payment_air::suite::kind_mode("pa2-d2g-pqzk"), Some(KeyMode::D2G));
    let o = Opts { reward: false, fee: 2, multi_asset: false, skew: 0 };
    let mut manifest = String::new();
    let mut launch_manifest = String::new();
    let mut cases = vec![];
    for (n_in, n_out) in [(1, 1), (1, 2)] {
        let shape = Shape::new(n_in, n_out).unwrap();
        let a = build(&Keys::generate(n_in, n_out), 70 + n_out as u64, true, o);
        let (own, other) = (KeyMode::D2G, KeyMode::D2N);
        let mut proofs = vec![];
        for (mode, out) in [(own, &dir), (other, &dir), (KeyMode::D2, &launch)] {
            let built = build_payment(&a.fields, &a.fields.context, mode).unwrap();
            let e = engine_for(mode, 20);
            let (_, vk) = payment_air::keygen(&e, &built.airs);
            if mode != other {
                let bytes = encode_vk(&vk);
                let name = format!("vk_{n_in}x{n_out}.bin");
                std::fs::write(out.join(&name), &bytes).unwrap();
                let line = format!("{n_in} {n_out} {} {name}\n", sha3_hex(&bytes));
                if mode == KeyMode::D2 { launch_manifest.push_str(&line) } else { manifest.push_str(&line) }
            }
            let proof = prove_raw(&e, built.airs, built.traces).unwrap();
            let v = PaymentVerifier::from_vk(e, mode, shape, vk.clone()).unwrap();
            proofs.push((v.encode(&proof).unwrap(), vk));
        }
        cases.push((shape, a, proofs));
    }
    std::fs::write(dir.join(MANIFEST), &manifest).unwrap();
    std::fs::write(launch.join(MANIFEST), &launch_manifest).unwrap();
    let s = SuiteVerifier::load(&dir, &sha3_hex(manifest.as_bytes()), KeyMode::D2G).expect("suite loads");
    let l = SuiteVerifier::load(&launch, &sha3_hex(launch_manifest.as_bytes()), KeyMode::D2).expect("launch suite loads");
    for (shape, a, proofs) in &cases {
        let (st, ctx) = (&a.fields.statement, &a.fields.context);
        let name = format!("{}x{}", shape.n_in, shape.n_out);
        s.verify(st, &proofs[0].0, ctx).unwrap_or_else(|e| panic!("{name}: its own circuit verifies: {e}"));
        assert!(s.verify(st, &proofs[1].0, ctx).is_err(), "{name}: the other circuit is refused");
        assert!(s.verify(st, &proofs[2].0, ctx).is_err(), "{name}: a launch proof is refused");
        let mut bad = proofs[0].0.clone();
        let k = bad.len() / 2;
        bad[k] ^= 1;
        assert!(s.verify(st, &bad, ctx).is_err(), "{name}: tampered proof");
        l.verify(st, &proofs[2].0, ctx).unwrap_or_else(|e| panic!("{name}: the launch suite verifies: {e}"));
        assert!(l.verify(st, &proofs[0].0, ctx).is_err(), "{name}: the launch suite refuses the new circuits");
    }

    // keys swapped against the table: each shape is refused when first used
    let mut swapped = String::new();
    for (shape, _, proofs) in &cases {
        let bytes = encode_vk(&proofs[1].1);
        let name = format!("wrong_{}x{}.bin", shape.n_in, shape.n_out);
        std::fs::write(dir.join(&name), &bytes).unwrap();
        swapped.push_str(&format!("{} {} {} {name}\n", shape.n_in, shape.n_out, sha3_hex(&bytes)));
    }
    std::fs::write(dir.join(MANIFEST), &swapped).unwrap();
    let w = SuiteVerifier::load(&dir, &sha3_hex(swapped.as_bytes()), KeyMode::D2G).expect("keys decode");
    for (_, a, proofs) in &cases {
        let e = w.verify(&a.fields.statement, &proofs[1].0, &a.fields.context).unwrap_err();
        assert!(e.contains("circuit of this shape"), "{e}");
        // the key is still there for another try
        assert_eq!(w.verify(&a.fields.statement, &proofs[1].0, &a.fields.context).unwrap_err(), e);
    }

    // a key of the circuit whose Keccak links are not its sponges
    let (shape, a, proofs) = &cases[1];
    let mut vk = proofs[0].1.clone();
    vk.inner.keccak[0].pre.swap(0, 1);
    let bytes = encode_vk(&vk);
    std::fs::write(dir.join("unlinked.bin"), &bytes).unwrap();
    let unlinked = format!("{} {} {} unlinked.bin\n", shape.n_in, shape.n_out, sha3_hex(&bytes));
    std::fs::write(dir.join(MANIFEST), &unlinked).unwrap();
    let u = SuiteVerifier::load(&dir, &sha3_hex(unlinked.as_bytes()), KeyMode::D2G).expect("key decodes");
    let e = u.verify(&a.fields.statement, &proofs[0].0, &a.fields.context).unwrap_err();
    assert!(e.contains("circuit of this shape"), "{e}");
    std::fs::remove_dir_all(&dir).ok();
}

/// Suite `pa2-d2w-pqzk` (1x2, its preset at stacked height 19): its own proofs verify, a D2G proof
/// of the same payment is refused, and the D2G suite refuses the D2W proof.
#[cfg(feature = "pqzk")]
#[test]
fn row_layout_suite_verifies_its_own_circuit() {
    use payment_air::{engine_for, payment::PaymentVerifier};

    let dir = std::env::temp_dir().join(format!("pa2-d2w-suite-{}", std::process::id()));
    assert_eq!(payment_air::suite::kind_mode("pa2-d2w-pqzk"), Some(KeyMode::D2W));
    let shape = Shape::new(1, 2).unwrap();
    let o = Opts { reward: false, fee: 2, multi_asset: false, skew: 0 };
    let a = build(&Keys::generate(1, 2), 91, true, o);
    let mut proofs = vec![];
    for (mode, h) in [(KeyMode::D2W, 19), (KeyMode::D2G, 20)] {
        let out = dir.join(format!("{mode:?}"));
        std::fs::create_dir_all(&out).unwrap();
        let built = build_payment(&a.fields, &a.fields.context, mode).unwrap();
        let e = engine_for(mode, h);
        let (_, vk) = payment_air::keygen(&e, &built.airs);
        let bytes = encode_vk(&vk);
        std::fs::write(out.join("vk_1x2.bin"), &bytes).unwrap();
        let manifest = format!("1 2 {} vk_1x2.bin\n", sha3_hex(&bytes));
        std::fs::write(out.join(MANIFEST), &manifest).unwrap();
        let proof = prove_raw(&e, built.airs, built.traces).unwrap();
        let v = PaymentVerifier::from_vk(e, mode, shape, vk).unwrap();
        let s = SuiteVerifier::load(&out, &sha3_hex(manifest.as_bytes()), mode).expect("suite loads");
        proofs.push((v.encode(&proof).unwrap(), s));
    }
    let (st, ctx) = (&a.fields.statement, &a.fields.context);
    proofs[0].1.verify(st, &proofs[0].0, ctx).unwrap_or_else(|e| panic!("its own circuit verifies: {e}"));
    assert!(proofs[0].1.verify(st, &proofs[1].0, ctx).is_err(), "a D2G proof is refused");
    assert!(proofs[1].1.verify(st, &proofs[0].0, ctx).is_err(), "the D2G suite refuses it");
    let mut bad = proofs[0].0.clone();
    let k = bad.len() / 2;
    bad[k] ^= 1;
    assert!(proofs[0].1.verify(st, &bad, ctx).is_err(), "tampered proof");
    std::fs::remove_dir_all(&dir).ok();
}

/// A D2G key may carry the listed wide-rate set: its proofs verify through the suite, a key with
/// any other set is refused.
#[cfg(feature = "pqzk")]
#[test]
fn gkr_suite_key_with_the_listed_set() {
    use openvm_stark_backend::StarkEngine;
    use openvm_stark_sdk::config::pq::{pq_app_params_tuned, WhirTuning};
    use payment_air::{listed_params, params_of, payment::PaymentVerifier, D2G_WIDE_RATE};

    let dir = std::env::temp_dir().join(format!("pa2-gkr-wide-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let o = Opts { reward: false, fee: 2, multi_asset: false, skew: 0 };
    let a = build(&Keys::generate(1, 2), 81, true, o);
    let b = build(&Keys::generate(1, 2), 82, true, o);
    let shape = Shape::new(1, 2).unwrap();
    let params = listed_params(KeyMode::D2G).remove(0);
    assert_eq!((params.log_blowup, params.l_skip + params.n_stack), (4, 19));
    let built = build_payment(&a.fields, &a.fields.context, KeyMode::D2G).unwrap();
    let e = payment_air::Engine::new(params.clone());
    let (_, vk) = payment_air::keygen(&e, &built.airs);
    assert_eq!(params_of(&vk, KeyMode::D2G).as_ref(), Ok(&params));
    assert!(params_of(&vk, KeyMode::D2N).is_err(), "listed for D2G only");
    for t in [WhirTuning { rest: 8, ..D2G_WIDE_RATE }, WhirTuning { log_stacked_height: 20, ..D2G_WIDE_RATE }] {
        let mut off = vk.clone();
        off.inner.params = pq_app_params_tuned(t).unwrap().with_leaf(openvm_stark_backend::MerkleLeaf::Coset);
        assert!(params_of(&off, KeyMode::D2G).is_err(), "{t:?} is not listed");
    }

    let bytes = encode_vk(&vk);
    std::fs::write(dir.join("vk_1x2.bin"), &bytes).unwrap();
    let manifest = format!("1 2 {} vk_1x2.bin\n", sha3_hex(&bytes));
    std::fs::write(dir.join(MANIFEST), &manifest).unwrap();
    let s = SuiteVerifier::load(&dir, &sha3_hex(manifest.as_bytes()), KeyMode::D2G).expect("suite loads");
    let proof = prove_raw(&e, built.airs, built.traces).unwrap();
    let proof = PaymentVerifier::from_vk(e, KeyMode::D2G, shape, vk).unwrap().encode(&proof).unwrap();
    let (st, ctx) = (&a.fields.statement, &a.fields.context);
    s.verify(st, &proof, ctx).expect("proof under the listed set verifies");
    assert!(s.verify(&b.fields.statement, &proof, &b.fields.context).is_err(), "bound to its statement");
    for k in [0, proof.len() / 3, proof.len() / 2, proof.len() - 1] {
        let mut bad = proof.clone();
        bad[k] ^= 1;
        assert!(s.verify(st, &bad, ctx).is_err(), "byte {k} flipped");
    }
    std::fs::remove_dir_all(&dir).ok();
}
