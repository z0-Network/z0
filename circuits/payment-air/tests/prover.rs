//! Wallet-side prover: manifest-bound proving-key cache, self-checked proofs.
#[path = "common/fixture.rs"]
mod fixture;

use fixture::{build, encode, Keys, Opts};
use openvm_stark_backend::StarkEngine;
use payment_air::{
    engine,
    payment::{build_payment, KeyMode},
    prover::Prover,
    suite::{encode_vk, sha3_hex, SuiteVerifier, MANIFEST},
};

#[test]
fn cached_keys_bound_to_the_manifest() {
    let root = std::env::temp_dir().join(format!("pa2-prover-{}", std::process::id()));
    let (keys_dir, cache) = (root.join("keys"), root.join("cache"));
    std::fs::create_dir_all(&keys_dir).unwrap();
    let keys = Keys::generate(1, 2);
    let o = Opts { reward: true, fee: 2, multi_asset: false, skew: 0 };
    let a = build(&keys, 61, false, o);
    // the operator key directory (verifying key of 1 -> 2 only)
    let built = build_payment(&a.fields, &a.fields.context, KeyMode::V1).unwrap();
    let (_, vk) = payment_air::keygen(&engine(20), &built.airs);
    let vkb = encode_vk(&vk);
    std::fs::write(keys_dir.join("vk_1x2.bin"), &vkb).unwrap();
    let manifest = format!("1 2 {} vk_1x2.bin\n", sha3_hex(&vkb));
    std::fs::write(keys_dir.join(MANIFEST), &manifest).unwrap();
    let pin = sha3_hex(manifest.as_bytes());
    let p = Prover { keys: keys_dir.clone(), manifest_sha3_512: pin.clone(), mode: KeyMode::V1, cache: cache.clone() };
    let mut phases = vec![];
    let proof = p.prove(&encode(&a.fields), &a.fields.context, &mut |e| phases.push(e.phase)).expect("first proof (keygen)");
    assert!(phases.contains(&"keygen"), "first use generates the proving key: {phases:?}");
    let size = std::fs::metadata(p.pk_path(a.fields.shape())).unwrap().len();
    assert!(size < 64 << 20, "format 2 caches no preprocessed prover data: {size} bytes");
    // a format-1 file (full preprocessed prover data) is deleted when seen
    let legacy = cache.join("pk_1x2.bin");
    std::fs::write(&legacy, b"format 1").unwrap();
    let suite = SuiteVerifier::load(&keys_dir, &pin, KeyMode::V1).unwrap();
    suite.verify(&a.fields.statement, &proof, &a.fields.context).expect("node-side verification");
    // second payment: cache hit
    let b = build(&keys, 62, false, o);
    let mut phases = vec![];
    let proof = p.prove(&encode(&b.fields), &b.fields.context, &mut |e| phases.push(e.phase)).unwrap();
    assert!(!phases.contains(&"keygen"), "cached: {phases:?}");
    assert!(phases.contains(&"preprocessed"), "preprocessed data rebuilt on load: {phases:?}");
    assert!(!legacy.exists(), "format-1 cache file deleted");
    suite.verify(&b.fields.statement, &proof, &b.fields.context).unwrap();
    // tampered cache: regenerated, still a valid proof
    let path = p.pk_path(b.fields.shape());
    let mut bytes = std::fs::read(&path).unwrap();
    let k = bytes.len() / 3;
    bytes[k] ^= 0x55;
    std::fs::write(&path, &bytes).unwrap();
    let mut phases = vec![];
    let proof = p.prove(&encode(&a.fields), &a.fields.context, &mut |e| phases.push(e.phase)).unwrap();
    suite.verify(&a.fields.statement, &proof, &a.fields.context).unwrap();
    assert!(phases.contains(&"keygen"), "a damaged cache is rebuilt: {phases:?}");
    // wrong pin, shape outside the manifest, other context
    let bad = Prover { manifest_sha3_512: "ab".repeat(64), ..Prover { keys: keys_dir.clone(), manifest_sha3_512: pin.clone(), mode: KeyMode::V1, cache: cache.clone() } };
    assert!(bad.prove(&encode(&a.fields), &a.fields.context, &mut |_| {}).is_err());
    // an empty cache path (the working directory) is refused, not silently used
    let no_cache = Prover { keys: keys_dir.clone(), manifest_sha3_512: pin.clone(), mode: KeyMode::V1, cache: "".into() };
    assert!(no_cache.prove(&encode(&a.fields), &a.fields.context, &mut |_| {}).unwrap_err().contains("cache"));
    let c = build(&Keys::generate(2, 2), 63, false, o);
    assert!(p.prove(&encode(&c.fields), &c.fields.context, &mut |_| {}).unwrap_err().contains("not in the pinned manifest"));
    let mut ctx = a.fields.context.clone();
    ctx.parent_height += 1;
    assert!(p.prove(&encode(&a.fields), &ctx, &mut |_| {}).is_err(), "context differs from the carried one");
    // serve: two requests of one shape in one session; the second reuses the loaded key
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let unhex = |s: &str| (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect::<Vec<u8>>();
    let requests = format!("prove {}\nprove {}\nprove zz\n", hex(&encode(&a.fields)), hex(&encode(&b.fields)));
    let mut out = Vec::new();
    let engine = engine(20);
    p.serve(&engine, &mut |_, t| t, "{\"ready\":true}", &mut std::io::Cursor::new(requests), &mut out).expect("ends at end of input");
    let out = String::from_utf8(out).unwrap();
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], "{\"ready\":true}");
    let answers: Vec<usize> =
        lines.iter().enumerate().filter(|(_, l)| l.starts_with("{\"proof\"") || l.starts_with("{\"error\"")).map(|(i, _)| i).collect();
    assert_eq!(answers.len(), 3, "{out:.2000}");
    let first = lines[1..answers[0]].join(" ");
    let second = lines[answers[0] + 1..answers[1]].join(" ");
    assert!(first.contains("\"preprocessed\""), "first proof loads: {first}");
    assert!(!second.contains("\"preprocessed\"") && !second.contains("keygen"), "second proof reuses the loaded key: {second}");
    for (i, f) in [(answers[0], &a.fields), (answers[1], &b.fields)] {
        let proof = unhex(lines[i].strip_prefix("{\"proof\":\"").unwrap().strip_suffix("\"}").unwrap());
        suite.verify(&f.statement, &proof, &f.context).expect("served proof verifies");
    }
    assert!(lines[answers[2]].contains("not hex"), "{}", lines[answers[2]]);
    // warm: the key is loaded before the first request, which then proves at once; a shape outside
    // the manifest or a malformed one is an error answer and the server goes on
    let requests = format!("warm 1x2
warm 2x2
warm 1
prove {}
", hex(&encode(&b.fields)));
    let mut out = Vec::new();
    p.serve(&engine, &mut |_, t| t, "{\"ready\":true}", &mut std::io::Cursor::new(requests), &mut out).expect("ends at end of input");
    let out = String::from_utf8(out).unwrap();
    let lines: Vec<&str> = out.lines().collect();
    let warmed = lines.iter().position(|l| *l == "{\"warm\":\"1x2\"}").expect("warm answer");
    assert!(lines[1..warmed].join(" ").contains("\"preprocessed\""), "warm loads the key: {out:.2000}");
    let errors: Vec<&&str> = lines.iter().filter(|l| l.starts_with("{\"error\"")).collect();
    assert_eq!(errors.len(), 2, "{out:.2000}");
    assert!(errors[0].contains("not in the pinned manifest") && errors[1].contains("warm <inputs>x<outputs>"), "{errors:?}");
    let proved = lines.iter().position(|l| l.starts_with("{\"proof\"")).expect("proof after warm");
    let after = lines[warmed + 1..proved].join(" ");
    assert!(!after.contains("\"preprocessed\"") && !after.contains("keygen"), "the warmed key is used: {after}");
    let proof = unhex(lines[proved].strip_prefix("{\"proof\":\"").unwrap().strip_suffix("\"}").unwrap());
    suite.verify(&b.fields.statement, &proof, &b.fields.context).expect("proof after warm verifies");
    // serve_cpu without holding the key: every proof reads it again from the cache
    let requests = format!("prove {}\nprove {}\n", hex(&encode(&a.fields)), hex(&encode(&b.fields)));
    let mut out = Vec::new();
    p.serve_cpu("{\"ready\":true}", false, &mut std::io::Cursor::new(requests), &mut out).expect("ends at end of input");
    let out = String::from_utf8(out).unwrap();
    let lines: Vec<&str> = out.lines().collect();
    let answers: Vec<usize> = lines.iter().enumerate().filter(|(_, l)| l.starts_with("{\"proof\"")).map(|(i, _)| i).collect();
    assert_eq!(answers.len(), 2, "{out:.2000}");
    let second = lines[answers[0] + 1..answers[1]].join(" ");
    assert!(second.contains("\"preprocessed\"") && !second.contains("keygen"), "the key is read again from the cache: {second}");
    let proof = unhex(lines[answers[1]].strip_prefix("{\"proof\":\"").unwrap().strip_suffix("\"}").unwrap());
    suite.verify(&b.fields.statement, &proof, &b.fields.context).expect("served proof verifies");
    // a protocol error ends the server; a changed pin is refused before `ready`
    assert!(p.serve(&engine, &mut |_, t| t, "r", &mut std::io::Cursor::new("hello\n"), &mut Vec::new()).is_err());
    assert!(bad.serve(&engine, &mut |_, t| t, "r", &mut std::io::Cursor::new(""), &mut Vec::new()).is_err());
    std::fs::remove_dir_all(&root).ok();
}
