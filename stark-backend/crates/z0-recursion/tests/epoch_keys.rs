//! The epoch root shapes and key package: the shape table, the package checks, and (ignored)
//! the generator of the release package and the measurement of a mainnet epoch.
//!
//! Release package, from the suite packages under a network directory and one dummy proof per
//! shape (`dummy_<name>.bin`):
//!
//!   Z0_NETWORK=<network dir> Z0_EPOCH_DUMMIES=<dir> Z0_EPOCH_OUT=<package dir> \
//!     cargo test --release -p z0-recursion --features keccak-gkr,shared-preprocessed,compact-proof,cpu-engine \
//!     --test epoch_keys -- --ignored --nocapture release_epoch_keys
//!
//! Keys depend on the shapes only, so a rebuild from any valid dummies gives the same root keys;
//! the manifest pins the dummies too. Lifted dummy tops go to `<package dir>/tops` (a producer's
//! cache, not part of the package); a run picks up the tops and root keys an earlier run wrote.

use std::path::{Path, PathBuf};

use z0_recursion::epoch::{load, load_verifier, manifest, payment_shape, sha3_hex, stake_shape, PackageError, Program, EPOCH_SHAPES};

#[test]
fn every_payment_and_stake_kind_has_one_shape() {
    assert_eq!(payment_shape(2, 1, 2), Some(1));
    assert_eq!(payment_shape(3, 8, 2), payment_shape(4, 8, 2));
    assert_eq!(payment_shape(3, 1, 4), None);
    assert_eq!(payment_shape(4, 1, 4).map(|s| EPOCH_SHAPES[s].name), Some("d2g-1x4"));
    assert_eq!(payment_shape(2, 1, 4), None);
    assert_eq!(payment_shape(5, 1, 2), None);
    assert_eq!(stake_shape(2, "attest").map(|s| EPOCH_SHAPES[s].name), Some("sa2-attest"));
    assert_eq!(stake_shape(2, "register"), None);
    assert_eq!(stake_shape(3, "exit"), None);
    for (i, s) in EPOCH_SHAPES.iter().enumerate() {
        assert!(EPOCH_SHAPES[..i].iter().all(|t| t.name != s.name && t.key != s.key && t.file != s.file), "{} twice", s.name);
        assert_eq!(s.key.len(), 128);
        let found = match s.program {
            Program::Payment { inputs, outputs } => s.suites.iter().map(|&suite| payment_shape(suite, inputs, outputs)).collect::<Vec<_>>(),
            Program::Stake(p) => s.suites.iter().map(|&suite| stake_shape(suite, p)).collect(),
        };
        assert!(found.iter().all(|f| *f == Some(i)), "{}", s.name);
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("z0-epoch-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A package over the first two shapes whose root key file is `root`.
fn package(dir: &Path, root: &[u8]) -> String {
    let shapes = &EPOCH_SHAPES[..2];
    let dummies: Vec<Vec<u8>> = (0..2).map(|i| vec![i as u8; 40]).collect();
    let values: Vec<Vec<u8>> = (0..2).map(|i| vec![i as u8 + 1, 0, 0, 0, 7, 0, 0, 0]).collect();
    for (s, (d, v)) in shapes.iter().zip(dummies.iter().zip(&values)) {
        std::fs::write(dir.join(format!("dummy_{}.bin", s.name)), d).unwrap();
        std::fs::write(dir.join(format!("values_{}.bin", s.name)), v).unwrap();
    }
    std::fs::write(dir.join("root_0.bin"), root).unwrap();
    let m = manifest(4, shapes, &dummies, &values, &[root.to_vec()]);
    std::fs::write(dir.join("manifest.txt"), &m).unwrap();
    sha3_hex(m.as_bytes())
}

#[test]
fn a_package_loads_only_under_its_pin_and_with_the_files_it_lists() {
    let dir = scratch("refused");
    let pin = package(&dir, b"not a key");
    let shapes = &EPOCH_SHAPES[..2];
    assert!(matches!(load(&dir, &pin[1..], shapes), Err(PackageError::Pin)));
    // Everything is checked up to the root key, which does not decode.
    assert_eq!(load(&dir, &pin, shapes).err(), Some(PackageError::Decode("root_0.bin".into())));
    // Another shape list is another manifest.
    assert_eq!(load(&dir, &pin, &EPOCH_SHAPES[1..3]).err(), Some(PackageError::Manifest(3)));
    std::fs::write(dir.join("values_d2-1x2.bin"), [2u8, 0, 0, 0, 8, 0, 0, 0]).unwrap();
    assert_eq!(load(&dir, &pin, shapes).err(), Some(PackageError::File("values_d2-1x2.bin".into())));
    std::fs::remove_file(dir.join("dummy_d2-1x1.bin")).unwrap();
    assert!(matches!(load(&dir, &pin, shapes), Err(PackageError::Read(_))));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_verifier_loads_the_package_without_the_dummy_proofs() {
    let dir = scratch("verifier");
    let pin = package(&dir, b"not a key");
    let shapes = &EPOCH_SHAPES[..2];
    for s in shapes {
        std::fs::remove_file(dir.join(format!("dummy_{}.bin", s.name))).unwrap();
    }
    assert!(matches!(load(&dir, &pin, shapes), Err(PackageError::Read(_))));
    // Past the dummies, to the root key, which does not decode.
    assert_eq!(load_verifier(&dir, &pin, shapes).err(), Some(PackageError::Decode("root_0.bin".into())));
    assert!(matches!(load_verifier(&dir, &pin[1..], shapes), Err(PackageError::Pin)));
    std::fs::write(dir.join("values_d2-1x1.bin"), [9u8, 0, 0, 0]).unwrap();
    assert_eq!(load_verifier(&dir, &pin, shapes).err(), Some(PackageError::File("values_d2-1x1.bin".into())));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(all(feature = "keccak-gkr", feature = "shared-preprocessed"))]
mod release {
    use std::{
        path::{Path, PathBuf},
        time::Instant,
    };

    use openvm_stark_backend::{proof::Proof, StarkEngine};
    use openvm_stark_sdk::config::pq::PqRefEngine;
    use z0_recursion::{
        circuit::SC,
        digest::tree_depth,
        epoch::{load, manifest, sha3_hex, values_file, EpochShape, EPOCH_KEYS_MAIN, EPOCH_MAX_DEPTH, EPOCH_PARAMS, EPOCH_SHAPES},
        mixed::{lifted_top, verify_mixed_root},
        tree::{prove_join, prove_leaf, prove_node, prove_root, root_key, subtree_top, Proven, Shape, Vk},
    };

    #[cfg(not(feature = "cpu-engine"))]
    type E = PqRefEngine<SC>;
    #[cfg(feature = "cpu-engine")]
    type E = openvm_stark_sdk::config::pq::PqCpuEngine<SC>;

    fn env_path(name: &str) -> Option<PathBuf> {
        std::env::var_os(name).map(PathBuf::from)
    }

    /// A shape's inner key and dummy proof, both checked: the key against the table, the dummy
    /// by the native verifier.
    struct Input {
        vk: Vk,
        proof: Proof<SC>,
        dummy: Vec<u8>,
    }

    fn input(network: &Path, dummies: &Path, s: &EpochShape) -> Input {
        let key = std::fs::read(network.join(s.file)).unwrap_or_else(|e| panic!("{}: {e}", s.file));
        assert_eq!(sha3_hex(&key), s.key, "key of {}", s.name);
        let vk: Vk = postcard::from_bytes(&key).expect("an inner key");
        let dummy = std::fs::read(dummies.join(format!("dummy_{}.bin", s.name))).unwrap_or_else(|e| panic!("dummy of {}: {e}", s.name));
        let mut reader = &dummy[..];
        let proof = Proof::<SC>::decode_with_links(&mut reader, Some(&vk.inner)).expect("a proof of the shape");
        assert!(reader.is_empty(), "trailing bytes after the dummy of {}", s.name);
        PqRefEngine::<SC>::new(vk.inner.params.clone()).verify(&vk, &proof).unwrap_or_else(|e| panic!("dummy of {}: {e:?}", s.name));
        Input { vk, proof, dummy }
    }

    /// `file` if an earlier run wrote it, else `make`'s, written.
    fn cached(file: &Path, make: impl FnOnce() -> Proven) -> Proven {
        if let Some(p) = std::fs::read(file).ok().and_then(|b| Proven::from_file(&b)) {
            return p;
        }
        let p = make();
        std::fs::write(file, p.to_file()).unwrap();
        p
    }

    /// The joining levels over `tops` at `depth`, each node in `dir` once proved. Levels above
    /// `levels` are left to another run (their nodes need more memory): `None` until then.
    fn joined(dir: &Path, depth: usize, mut level: Vec<Proven>, levels: usize) -> Option<Proven> {
        for l in 1.. {
            let mut next = Vec::new();
            for (i, g) in level.chunks(EPOCH_PARAMS.fan_in).enumerate() {
                let file = dir.join(format!("join_{depth}_{l}_{i}.bin"));
                let node = match std::fs::read(&file).ok().and_then(|b| Proven::from_file(&b)) {
                    Some(n) => n,
                    None if l <= levels => {
                        let start = Instant::now();
                        let n = prove_join::<E>(&EPOCH_PARAMS, g);
                        std::fs::write(&file, n.to_file()).unwrap();
                        eprintln!("join {depth} level {l} node {i}: {:.1} s", start.elapsed().as_secs_f64());
                        n
                    }
                    None => return None,
                };
                next.push(node);
            }
            if next.len() == 1 {
                return next.pop();
            }
            level = next;
        }
        unreachable!()
    }

    fn join_levels() -> usize {
        std::env::var("Z0_EPOCH_JOIN_LEVELS").map_or(usize::MAX, |v| v.parse().expect("Z0_EPOCH_JOIN_LEVELS"))
    }

    /// The release package. `Z0_EPOCH_DEPTH` (default `EPOCH_MAX_DEPTH`) is the deepest root;
    /// `Z0_EPOCH_JOIN_LEVELS` caps the joining levels this run proves, so the lifts can run on
    /// one machine and the upper joins and root keys on a larger one over the same directory.
    #[test]
    #[ignore]
    fn release_epoch_keys() {
        let (Some(network), Some(dummies), Some(out)) = (env_path("Z0_NETWORK"), env_path("Z0_EPOCH_DUMMIES"), env_path("Z0_EPOCH_OUT")) else {
            eprintln!("Z0_NETWORK, Z0_EPOCH_DUMMIES or Z0_EPOCH_OUT not set: skipped");
            return;
        };
        let max_depth = std::env::var("Z0_EPOCH_DEPTH").map_or(EPOCH_MAX_DEPTH, |d| d.parse().expect("Z0_EPOCH_DEPTH"));
        let levels = join_levels();
        let tp = EPOCH_PARAMS;
        let tops_dir = out.join("tops");
        std::fs::create_dir_all(&tops_dir).unwrap();
        let mut tops: Vec<Proven> = Vec::new();
        let mut roots = Vec::new();
        for depth in 0..=max_depth {
            let below = std::mem::take(&mut tops);
            for (k, s) in EPOCH_SHAPES.iter().enumerate() {
                let start = Instant::now();
                let top = cached(&tops_dir.join(format!("{}_{depth}.bin", s.name)), || match depth {
                    0 => {
                        let i = input(&network, &dummies, s);
                        prove_leaf::<E>(&tp, &i.vk, i.proof)
                    }
                    _ => prove_node::<E>(&tp, &[&below[k]]),
                });
                eprintln!("top {} depth {depth}: {:.1} s", s.name, start.elapsed().as_secs_f64());
                tops.push(top);
            }
            let file = out.join(format!("root_{depth}.bin"));
            let root = match std::fs::read(&file) {
                Ok(bytes) => Some(bytes),
                Err(_) => joined(&tops_dir, depth, tops.clone(), levels).map(|top| {
                    let start = Instant::now();
                    let (params, vk) = root_key(&tp, &top);
                    assert_eq!(params, vk.inner.params, "a root key carries its parameters");
                    let bytes = postcard::to_allocvec(&vk).unwrap();
                    std::fs::write(&file, &bytes).unwrap();
                    eprintln!("root key depth {depth}: {:.1} s", start.elapsed().as_secs_f64());
                    bytes
                }),
            };
            match &root {
                Some(r) => println!("root {depth} {}", sha3_hex(r)),
                None => println!("root {depth} pending"),
            }
            roots.push(root);
        }
        let Some(roots) = roots.into_iter().collect::<Option<Vec<_>>>() else {
            println!("root keys pending: no manifest yet");
            return;
        };
        // Every dummy is checked again, with the tops of every depth over it.
        let (mut dummy, mut values) = (Vec::new(), Vec::new());
        for s in &EPOCH_SHAPES {
            let i = input(&network, &dummies, s);
            let pv = i.proof.public_values.concat();
            for depth in 0..=max_depth {
                let top = Proven::from_file(&std::fs::read(tops_dir.join(format!("{}_{depth}.bin", s.name))).unwrap()).unwrap();
                assert_eq!(top.public_values(), lifted_top(&[&pv], tp.fan_in, depth), "top of {} at depth {depth}", s.name);
            }
            values.push(values_file(&pv));
            std::fs::write(out.join(format!("dummy_{}.bin", s.name)), &i.dummy).unwrap();
            std::fs::write(out.join(format!("values_{}.bin", s.name)), values.last().unwrap()).unwrap();
            dummy.push(i.dummy);
        }
        let m = manifest(tp.fan_in, &EPOCH_SHAPES, &dummy, &values, &roots);
        std::fs::write(out.join("manifest.txt"), &m).unwrap();
        let pin = sha3_hex(m.as_bytes());
        println!("{m}manifest.txt SHA3-512 {pin}");
        let keys = load(&out, &pin, &EPOCH_SHAPES).expect("the package loads");
        assert_eq!(keys.keys.keys.len(), max_depth + 1);
        if max_depth == EPOCH_MAX_DEPTH {
            assert_eq!(pin, EPOCH_KEYS_MAIN, "the main package is the pinned one");
        }
    }

    /// A day of mainnet at fan-in 4: `Z0_EPOCH_MIX` (`<shape>:<count>,...`) proofs, each shape's
    /// dummy standing in for its proofs, in a package built by [`release_epoch_keys`] at
    /// `Z0_EPOCH_OUT` whose `tops` serve the shapes without proofs. The root verifies natively
    /// against the statements; a flipped byte and a missing entry are refused.
    /// `Z0_EPOCH_PHASE=tops` proves the subtrees only (to `<package dir>/epoch`), `root` the
    /// joining levels and the root over them (as `prove_mixed_root`).
    #[test]
    #[ignore]
    fn mainnet_epoch_measure() {
        let (Some(network), Some(dir), Ok(mix)) = (env_path("Z0_NETWORK"), env_path("Z0_EPOCH_OUT"), std::env::var("Z0_EPOCH_MIX")) else {
            eprintln!("Z0_NETWORK, Z0_EPOCH_OUT or Z0_EPOCH_MIX not set: skipped");
            return;
        };
        let phase = std::env::var("Z0_EPOCH_PHASE").unwrap_or_default();
        let inputs: Vec<Input> = EPOCH_SHAPES.iter().map(|s| input(&network, &dir, s)).collect();
        let mut counts = vec![0usize; EPOCH_SHAPES.len()];
        for part in mix.split(',') {
            let (name, n) = part.split_once(':').expect("<shape>:<count>");
            let s = EPOCH_SHAPES.iter().position(|s| s.name == name).unwrap_or_else(|| panic!("no shape {name}"));
            counts[s] = n.parse().expect("a count");
        }
        // Block order interleaves the shapes; the tree groups them by shape.
        let total: usize = counts.iter().sum();
        let mut order = Vec::with_capacity(total);
        let mut left = counts.clone();
        while order.len() < total {
            for (s, n) in left.iter_mut().enumerate() {
                if *n > 0 {
                    *n -= 1;
                    order.push(s);
                }
            }
        }
        let work = dir.join("epoch");
        std::fs::create_dir_all(&work).unwrap();
        let top_file = |s: usize| work.join(format!("top_{}.bin", EPOCH_SHAPES[s].name));
        let present = counts.iter().filter(|&&n| n > 0).count();
        eprintln!("epoch: {total} proofs of {present} shapes, {} shapes absent", EPOCH_SHAPES.len() - present);
        let depth = counts.iter().filter(|&&n| n > 0).map(|&n| tree_depth(n, EPOCH_PARAMS.fan_in)).max().unwrap();
        if phase != "root" {
            // One file per subtree, so that an interrupted run goes on with the next shape.
            let tops = dir.join("tops");
            for (s, i) in inputs.iter().enumerate() {
                if top_file(s).exists() {
                    continue;
                }
                let start = Instant::now();
                let top = match counts[s] {
                    0 => Proven::from_file(&std::fs::read(tops.join(format!("{}_{depth}.bin", EPOCH_SHAPES[s].name))).unwrap()).unwrap(),
                    n => subtree_top::<E>(&EPOCH_PARAMS, &Shape { vk: &i.vk, dummy: &i.proof }, vec![i.proof.clone(); n], depth),
                };
                std::fs::write(top_file(s), top.to_file()).unwrap();
                eprintln!("subtree {} ({} proofs): {:.0} s", EPOCH_SHAPES[s].name, counts[s], start.elapsed().as_secs_f64());
            }
            if phase == "tops" {
                return;
            }
        }
        let tops: Vec<Proven> = (0..EPOCH_SHAPES.len()).map(|s| Proven::from_file(&std::fs::read(top_file(s)).unwrap()).unwrap()).collect();
        // The joining levels as in prove_mixed_root, each node kept, so that the levels that
        // need more memory can run elsewhere (`Z0_EPOCH_JOIN_LEVELS`).
        let Some(top) = joined(&work, depth, tops, join_levels()) else {
            println!("epoch root pending: upper joining levels left");
            return;
        };
        let start = Instant::now();
        let root = prove_root::<E>(&EPOCH_PARAMS, &top, total);
        let prove_s = start.elapsed().as_secs_f64();
        let bytes = root.bytes();
        let pin = sha3_hex(&std::fs::read(dir.join("manifest.txt")).unwrap());
        let package = load(&dir, &pin, &EPOCH_SHAPES).expect("the package loads");
        let leaves: Vec<(usize, Vec<_>)> = order.iter().map(|&s| (s, inputs[s].proof.public_values.concat())).collect();
        let start = Instant::now();
        verify_mixed_root(&package.keys, &leaves, &bytes).expect("the root verifies against the statements");
        let verify_s = start.elapsed().as_secs_f64();
        let mut bad = bytes.clone();
        let at = bad.len() / 2;
        bad[at] ^= 1;
        assert!(verify_mixed_root(&package.keys, &leaves, &bad).is_err(), "a flipped byte is refused");
        assert!(verify_mixed_root(&package.keys, &leaves[..total - 1], &bytes).is_err(), "a missing entry is refused");
        println!("epoch root: depth {depth}, {total} proofs, root proof {prove_s:.0} s, {} bytes, verify {verify_s:.2} s", bytes.len());
    }
}
