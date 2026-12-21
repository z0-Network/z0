//! Epoch roots over mainnet payments: root keys built from a real 1x2 payment of the launch
//! suite (suite 2, PA2-MAIN), a root over the first payments of that shape proved by
//! `epoch_verifier::Prover` from their proofs as blocks carry them, and checked through
//! `epoch_verifier::load` the way a node checks one: it verifies, and a changed proof, another
//! order and a missing entry are refused.
//!
//! `Z0_MAINNET_SNAPSHOT` names a directory as in tests/mainnet_auxlock.rs, whose genesis and
//! key packages this build opens (every payment suite of the profile). Optional:
//! `Z0_EPOCH_ROOT_PAYMENTS` (default 2, a tree of depth 1), `Z0_EPOCH_ROOT_KEYS` (where the key
//! package is written, kept), `Z0_EPOCH_ROOT_SAMPLE` (where the sample payment is written as
//! `vk.postcard` and `proof.bin`, the input of `examples/epoch_root_keys.rs`),
//! `Z0_EPOCH_ROOT_THREADS` (default 3).
//!
//!   cargo test --release -p z0-node --features pqzk --test epoch_root_mainnet -- --ignored --nocapture
//!
//! Two payment leaves, one node and a root, and the keys (one more leaf and node): tens of
//! minutes, about 5 GB at the peak.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use openvm_stark_backend::codec::Encode;
use openvm_stark_backend::p3_field::PrimeField32;
use payment_air_zk::payment::Shape;
use payment_air_zk::suite::{kind_mode, SuiteVerifier};
use sha3::{Digest, Sha3_512};
use z0_ledger::epoch::{EpochEntry, EpochLeafKey, EpochRootProver, PAYMENT};
use z0_ledger::PaymentTx;
use z0_node::epoch_verifier::{self, Package, Prover, SuiteKeys, TreeParams};
use z0_node::Node;
use z0_recursion::digest::tree_depth;
use z0_relation::PaymentStatement;

const SUITE: u16 = 2;

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|x| x.parse().ok()).unwrap_or(default)
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &to.join(e.file_name()));
        } else {
            std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
        }
    }
}

fn data_dir(snap: &Path) -> PathBuf {
    let d = std::env::temp_dir().join(format!("z0-epoch-root-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::copy(snap.join("blocks-snap.z0"), d.join("blocks.z0")).unwrap();
    std::fs::copy(snap.join("genesis-snap.json"), d.join("genesis.json")).unwrap();
    for kind in ["payment-suites", "stake-suites"] {
        copy_dir(&snap.join(kind), &d.join(kind));
    }
    d
}

fn shape(tx: &PaymentTx) -> Option<Shape> {
    let s = PaymentStatement::from_bytes(&tx.statement).ok()?;
    Shape::new(s.input_nullifiers.len(), s.outputs.len())
}

#[test]
#[ignore]
fn a_root_over_mainnet_payments_verifies_and_nothing_else_does() {
    let Some(snap) = std::env::var_os("Z0_MAINNET_SNAPSHOT").map(PathBuf::from) else {
        eprintln!("Z0_MAINNET_SNAPSHOT unset: skipped");
        return;
    };
    let n = env_usize("Z0_EPOCH_ROOT_PAYMENTS", 2);
    let threads = env_usize("Z0_EPOCH_ROOT_THREADS", 3);
    let d = data_dir(&snap);
    let t = Instant::now();
    let (node, _) = Node::open_existing(&d).expect("the snapshot replays");
    eprintln!("replayed to height {} in {:.0} s", node.height(), t.elapsed().as_secs_f64());

    let suite = node.payment_suites().iter().find(|s| s.suite == SUITE).expect("suite 2").clone();
    let keys_dir = d.join("payment-suites").join("pa2-main");
    let mode = kind_mode(&suite.kind).expect("a kind of this build");
    let sv = Arc::new(SuiteVerifier::load(&keys_dir, &suite.manifest_sha3_512, mode).expect("the suite keys"));
    let one_by_two = Shape::new(1, 2).unwrap();

    // The first payments of the shape on the active chain, each with the context the ledger
    // derives for it, whose proofs verify.
    let ledger = node.chain().ledger();
    let mut picked: Vec<(PaymentTx, Vec<u8>)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    z0_node::store::scan(&d.join("blocks.z0"), |_, _, block| {
        for tx in &block.body.payments {
            if picked.len() == n || tx.proof_suite != SUITE || shape(tx) != Some(one_by_two) || !seen.insert(tx.statement.clone()) {
                continue;
            }
            let statement = PaymentStatement::from_bytes(&tx.statement).unwrap();
            let Some(context) = ledger.context_at(statement.anchor, tx.reference_height) else { continue };
            if sv.verify(&tx.statement, &tx.proof, &context).is_ok() {
                picked.push((tx.clone(), z0_ledger::encode_context(&context)));
            }
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(picked.len(), n, "payments 1x2 of suite 2 in the snapshot");

    // The node's verifier gives the leaf input: the public values of the whole proof.
    let mut full = Vec::new();
    for (tx, context) in &picked {
        let context = z0_ledger::epoch::decode_context(context).unwrap();
        let (s, vk, proof) = sv.full_proof(&tx.statement, &tx.proof, &context).expect("the full proof");
        assert_eq!(s, one_by_two);
        let values: Vec<u32> = proof.public_values.concat().iter().map(|x| x.as_canonical_u32()).collect();
        assert_eq!(suite.verifier.public_values(&tx.statement, &context).unwrap(), values);
        full.push((vk.clone(), proof));
    }
    if let Ok(dir) = std::env::var("Z0_EPOCH_ROOT_SAMPLE") {
        let dir = PathBuf::from(dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("vk.postcard"), payment_air_zk::suite::encode_vk(&full[0].0)).unwrap();
        std::fs::write(dir.join("proof.bin"), full[0].1.encode_to_vec().unwrap()).unwrap();
    }

    // The ledger is not needed from here on, and proving peaks at several GB.
    drop(node);
    let tp = TreeParams::EPOCH;
    let depth = tree_depth(n, tp.fan_in);
    let t = Instant::now();
    let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().unwrap();
    let keys = pool.install(|| epoch_verifier::root_keys(&tp, &full[0].0, full[0].1.clone(), depth));
    let keys_s = t.elapsed().as_secs_f64();
    let leaf_key: [u8; 64] = hex::decode(&suite.manifest_sha3_512).unwrap().try_into().unwrap();
    let package = Package { fan_in: tp.fan_in, suites: vec![SuiteKeys { suite: SUITE, leaf_key, shapes: vec![(one_by_two, keys)] }] };
    let out = std::env::var_os("Z0_EPOCH_ROOT_KEYS").map(PathBuf::from).unwrap_or_else(|| d.join("epoch-roots"));
    let pin = epoch_verifier::write_package(&out, &package).unwrap();
    eprintln!("root keys of depths 0..={depth} in {keys_s:.0} s, manifest {pin}");

    let (leaves, verifier) = epoch_verifier::load(&out, &pin, vec![(SUITE, suite.verifier.clone())]).expect("the package loads");
    assert_eq!(leaves, vec![EpochLeafKey { stake: false, suite: SUITE, key: leaf_key }]);
    assert!(epoch_verifier::load(&out, &pin, vec![]).is_err(), "a package for a suite the node does not have");

    let entries: Vec<EpochEntry> = picked
        .iter()
        .map(|(tx, context)| EpochEntry { kind: PAYMENT, suite: SUITE, statement: Sha3_512::digest(&tx.statement).into(), context: context.clone() })
        .collect();
    let statements: Vec<Vec<u8>> = picked.iter().map(|(tx, _)| tx.statement.clone()).collect();
    let proofs: Vec<Vec<u8>> = picked.iter().map(|(tx, _)| tx.proof.clone()).collect();
    let refs: Vec<&EpochEntry> = entries.iter().collect();
    let digest = [0u8; 64];

    let prover = Prover::new(threads, vec![(SUITE, sv.clone())]).unwrap();
    let t = Instant::now();
    let root = prover.prove(&digest, &refs, &statements, &proofs).expect("the root proves");
    let prove_s = t.elapsed().as_secs_f64();

    let check = |refs: &[&EpochEntry], statements: &[Vec<u8>], proof: &[u8]| verifier.verify(&digest, refs, &|i| statements.get(i).cloned(), proof);
    let t = Instant::now();
    check(&refs, &statements, &root).expect("the root verifies");
    let verify_s = t.elapsed().as_secs_f64();
    eprintln!("root over {n} payments (depth {depth}): {} bytes, proved in {prove_s:.0} s on {threads} threads, verified in {verify_s:.3} s", root.len());

    for at in [root.len() / 3, root.len() / 2, root.len() - 100] {
        let mut changed = root.clone();
        changed[at] ^= 1;
        assert!(check(&refs, &statements, &changed).is_err(), "a byte changed at {at}");
    }
    if n > 1 {
        let (mut order, mut swapped) = (refs.clone(), statements.clone());
        order.swap(0, 1);
        swapped.swap(0, 1);
        assert!(check(&order, &swapped, &root).is_err(), "another order");
    }
    let last = n - 1;
    if n > 1 {
        assert!(check(&refs[..last], &statements[..last], &root).is_err(), "a missing entry");
    }
    let mut other = statements.clone();
    other[0] = statements[last].clone();
    assert!(check(&refs, &other, &root).is_err(), "a statement that is not the entry's");
    let mut moved = entries[0].clone();
    let mut ctx = z0_ledger::epoch::decode_context(&moved.context).unwrap();
    ctx.parent_height += 1;
    moved.context = z0_ledger::encode_context(&ctx);
    let mut with_moved = refs.clone();
    with_moved[0] = &moved;
    assert!(check(&with_moved, &statements, &root).is_err(), "another context");

    let _ = std::fs::remove_dir_all(&d);
}
