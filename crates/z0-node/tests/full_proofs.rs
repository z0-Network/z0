//! Whole proofs from the pruned bytes blocks carry: for every payment and stake shape of the
//! epoch key set that has a fixture, the wire bytes are expanded under the shape's pinned key,
//! the result is the engine proof the prover made, the plain verifier accepts it, and changed
//! bytes are refused.
//!
//! `Z0_NETWORK` names a directory with the main `payment-suites/` and `stake-suites/` key
//! packages, `Z0_PROOF_FIXTURES` one with, per shape name of `z0_recursion::epoch::EPOCH_SHAPES`,
//! `wire_<name>.bin` (the prover's output) and `dummy_<name>.bin` (the same proof in the engine
//! encoding). Shapes without both files are skipped; at least one of each kind must be there.
//!
//!   cargo test --release -p z0-node --features pqzk --test full_proofs -- --ignored --nocapture

use std::path::{Path, PathBuf};
use std::time::Instant;

use openvm_stark_backend::codec::Encode;
use openvm_stark_backend::proof::Proof;
use openvm_stark_backend::StarkEngine;
use payment_air_zk::payment::Shape;
use payment_air_zk::suite::{kind_mode, sha3_hex, SuiteVerifier};
use payment_air_zk::verifier::ShapeVerifier;
use payment_air_zk::SC;
use stake_air_zk::suite::StakeProgram;
use z0_recursion::epoch::{Program, EPOCH_SHAPES};

fn env_dir(name: &str) -> PathBuf {
    PathBuf::from(std::env::var(name).unwrap_or_else(|_| panic!("set {name}")))
}

fn pin(dir: &Path) -> String {
    sha3_hex(&std::fs::read(dir.join("manifest.txt")).expect("a manifest"))
}

/// Expands `wire` under `v` with the public values of `full`, checks it is `full` and that the
/// plain verifier takes it, and that a changed byte is refused.
fn expands_to(v: &ShapeVerifier, wire: &[u8], full: &[u8]) {
    let mut reader = full;
    let want = Proof::<SC>::decode_with_links(&mut reader, Some(&v.vk.inner)).expect("an engine proof");
    assert!(reader.is_empty());
    let expand = |bytes: &[u8]| -> Result<Proof<SC>, String> {
        let w = payment_air_zk::wire::decode(&v.engine, &v.vk, bytes, want.public_values.clone(), v.prep.as_ref(), v.encoding)?;
        payment_air_zk::wire::expand(&v.engine, &v.vk, &w, v.prep.as_ref())
    };
    let got = expand(wire).expect("the wire bytes expand");
    assert!(wire.len() < full.len());
    assert_eq!(got.encode_to_vec().unwrap(), full, "the expanded proof is the prover's");
    v.engine.verify(&v.vk, &got).expect("the plain verifier takes it");
    let mut bad = wire.to_vec();
    let at = bad.len() / 2;
    bad[at] ^= 1;
    assert!(expand(&bad).is_err(), "a changed byte is refused");
}

#[test]
#[ignore]
fn pruned_payment_and_stake_proofs_expand_to_the_proofs_their_provers_made() {
    let (network, fixtures) = (env_dir("Z0_NETWORK"), env_dir("Z0_PROOF_FIXTURES"));
    let (mut payments, mut stakes) = (0, 0);
    let mut suites: Vec<(PathBuf, SuiteVerifier)> = Vec::new();
    let mut stake = None;
    for s in EPOCH_SHAPES {
        let (wire, full) = (fixtures.join(format!("wire_{}.bin", s.name)), fixtures.join(format!("dummy_{}.bin", s.name)));
        let (Ok(wire), Ok(full)) = (std::fs::read(&wire), std::fs::read(&full)) else {
            eprintln!("{}: no fixture", s.name);
            continue;
        };
        let dir = network.join(s.file).parent().unwrap().to_path_buf();
        let t = Instant::now();
        match s.program {
            Program::Payment { inputs, outputs } => {
                if !suites.iter().any(|(d, _)| *d == dir) {
                    let kind = if s.suites.contains(&2) { "pa2-d2-pqzk" } else { "pa2-d2g-pqzk" };
                    suites.push((dir.clone(), SuiteVerifier::load(&dir, &pin(&dir), kind_mode(kind).unwrap()).expect("the payment keys")));
                }
                let suite = &suites.iter().find(|(d, _)| *d == dir).unwrap().1;
                let v = suite.shape(Shape::new(inputs, outputs).unwrap()).expect("the shape's key");
                expands_to(&v.inner, &wire, &full);
                payments += 1;
            }
            Program::Stake(name) => {
                let suite = stake.get_or_insert_with(|| stake_air_zk::suite::load(&dir, &pin(&dir), 20).expect("the stake keys"));
                let v = suite.program(StakeProgram::parse(name).unwrap()).expect("the program's key");
                expands_to(v, &wire, &full);
                stakes += 1;
            }
        }
        eprintln!("{}: {} wire bytes expand to {} ({:.1} s)", s.name, wire.len(), full.len(), t.elapsed().as_secs_f64());
    }
    assert!(payments > 0 && stakes > 0, "fixtures of both kinds");
}
