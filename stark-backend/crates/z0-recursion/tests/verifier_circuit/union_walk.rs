//! The union walk against the per-path walk on a real payment proof: the same nodes, the same
//! roots, and the same verdict on the valid proof and on changed openings. `Z0_PAYMENT_LEAF` is
//! the directory with `vk.postcard` and `proof.bin` (a launch proof; with `zk-inner` one with the
//! ZK layer).
//!
//!   cargo test --release -p z0-recursion --features shared-preprocessed,compact-proof \
//!     --test verifier_circuit union_walk -- --ignored --nocapture

use std::collections::HashMap;

use openvm_stark_backend::{codec::Decode, hasher::MerkleHasher, hasher_p24::p24_merkle_hasher};
use z0_recursion::{circuit::Change, ef10::Ef10, merkle::merkle_rows, whir_hash::ROWS_PER_NODE};

use super::*;

fn load() -> Option<(MultiStarkVerifyingKey<SC>, Proof<SC>)> {
    let Ok(dir) = std::env::var("Z0_PAYMENT_LEAF") else {
        eprintln!("Z0_PAYMENT_LEAF not set: skipped");
        return None;
    };
    let dir = std::path::PathBuf::from(dir);
    let vk = postcard::from_bytes(&std::fs::read(dir.join("vk.postcard")).unwrap()).expect("payment verifying key");
    let proof = Proof::<SC>::decode_from_bytes(&std::fs::read(dir.join("proof.bin")).unwrap()).expect("payment proof");
    Some((vk, proof))
}

fn walk_opts(union: bool) -> Options {
    Options { union, ..opts() }
}

fn checked(fx: &VerifierCircuit<SC>, cells: usize) -> bool {
    let engine = PqRefEngine::<SC>::new(node_params(20, (cells >> 20).next_power_of_two().max(64) * 2, 3));
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.debug(&fx.airs(), &fx.proving_ctx()))).is_ok()
}

fn natively_accepted(params: &SystemParams, vk: &MultiStarkVerifyingKey<SC>, proof: &Proof<SC>) -> bool {
    let engine = PqRefEngine::<SC>::new(params.clone());
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.verify(vk, proof).is_ok())).unwrap_or(false)
}

#[test]
#[ignore]
fn union_walk_agrees_with_the_paths() {
    let Some((vk, proof)) = load() else { return };
    let params = vk.inner.params.clone();
    assert!(natively_accepted(&params, &vk, &proof));
    let paths = VerifierCircuit::<SC>::build(&vk, proof.clone(), None, true, HashBase::default(), &walk_opts(false));
    let union = VerifierCircuit::<SC>::build(&vk, proof.clone(), None, true, HashBase::default(), &walk_opts(true));
    let (pp, up) = (&paths.plan, &union.plan);
    assert!(up.union && up.paths.is_empty() && !pp.paths.is_empty());
    assert_eq!(pp.roots, up.roots);
    assert_eq!(pp.leaf_shapes.len(), up.leaf_shapes.len());

    // Every node of the walk is the node the paths pass at its position, every position the paths
    // pass is in the walk, and the walk's roots are the commitments.
    let hasher = p24_merkle_hasher();
    let cosets = VerifierCircuit::<SC>::cosets(&union.proof, &union.layout, &union.whir);
    let mut on_paths: HashMap<(usize, usize, u32), [BabyBear; 16]> = HashMap::new();
    for (g, c) in cosets.iter().enumerate() {
        let mut cur = up.bound[g].2;
        assert_eq!(cur, pp.paths[g].leaf);
        assert_eq!(up.bound[g].1, c.index);
        for (l, s) in c.siblings.iter().enumerate() {
            let i = c.index >> l;
            cur = if i & 1 == 0 { hasher.compress(cur, *s) } else { hasher.compress(*s, cur) };
            on_paths.insert((c.commit, l + 1, i >> 1), cur);
        }
        assert_eq!(cur, union.commits[c.commit]);
    }
    let mut seen = std::collections::HashSet::new();
    for ((tree, level), n) in up.top_shape.iter().zip(&up.top_nodes) {
        assert_eq!(on_paths.get(&(*tree, *level, n.idx)), Some(&hasher.compress(n.left, n.right)));
        seen.insert((*tree, *level, n.idx));
    }
    assert_eq!(seen.len(), on_paths.len(), "the walk holds every node of the union once");

    let (cells_p, cells_u) = (paths.describe("payment leaf, paths"), union.describe("payment leaf, union walk"));
    let per_path = merkle_rows(&paths.depths()) + pp.top_shape.len() * ROWS_PER_NODE;
    let walk = up.top_shape.len() * ROWS_PER_NODE;
    eprintln!(
        "permutations: paths and tops {per_path}, union walk room {walk}, distinct nodes {} ({}); cells {cells_p} -> {cells_u}",
        seen.len() * ROWS_PER_NODE,
        cosets.len()
    );
    assert!(seen.len() * ROWS_PER_NODE <= walk && walk <= per_path, "the room holds the union and no more than the paths");
    assert!(checked(&paths, cells_p), "paths accept the valid proof");
    assert!(checked(&union, cells_u), "the union walk accepts the valid proof");

    // Levels of path `q` whose sibling the walk takes from the proof (sent) or computes from
    // another query (redundant: the pruned wire format does not carry it).
    let levels = |round: usize, q: usize, sent: bool| -> Vec<usize> {
        let idx: Vec<u32> = union.whir.rounds[round].queries.iter().map(|x| x.index as u32).collect();
        let depth = cosets.iter().find(|c| c.round == round).unwrap().siblings.len();
        (0..depth).filter(|&l| idx.iter().any(|&i| i >> l == (idx[q] >> l) ^ 1) != sent).collect()
    };
    let (low, high) = (levels(0, 7, true)[0], *levels(0, 2, true).last().unwrap());
    let cw = levels(1, 2, true)[2];
    let redundant = *levels(0, 2, false).last().expect("a computed sibling");
    eprintln!("changed sibling levels: round 0 {low} and {high}, codeword {cw}, redundant {redundant}");
    let cell = |p: &mut Proof<SC>, _: &mut [BabyBear]| p.whir_proof.initial_round_opened_rows[0][5][3][0] += BabyBear::ONE;
    let sibling = move |p: &mut Proof<SC>, _: &mut [BabyBear]| p.whir_proof.initial_round_merkle_proofs[0][7][low][0] += BabyBear::ONE;
    let top_sibling = move |p: &mut Proof<SC>, _: &mut [BabyBear]| p.whir_proof.initial_round_merkle_proofs[0][2][high][0] += BabyBear::ONE;
    let cw_sibling = move |p: &mut Proof<SC>, _: &mut [BabyBear]| p.whir_proof.codeword_merkle_proofs[0][2][cw][0] += BabyBear::ONE;
    let cw_value = |p: &mut Proof<SC>, _: &mut [BabyBear]| p.whir_proof.codeword_opened_values[1][3][0] += Ef10::ONE;
    let computed = move |p: &mut Proof<SC>, _: &mut [BabyBear]| p.whir_proof.initial_round_merkle_proofs[0][2][redundant][0] += BabyBear::ONE;
    let verdict = |change: Change, union: bool| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            VerifierCircuit::<SC>::build(&vk, proof.clone(), Some(change), false, HashBase::default(), &walk_opts(union))
        }))
        .map(|fx| checked(&fx, if union { cells_u } else { cells_p }))
        .unwrap_or(false)
    };
    // A sibling that another query computes is not on the wire; both walks use the computed
    // node and ignore the copy, as the pruned native verifier does.
    let mut changed = proof.clone();
    computed(&mut changed, &mut []);
    let native = natively_accepted(&params, &vk, &changed);
    let (p, u) = (verdict(&computed, false), verdict(&computed, true));
    eprintln!("redundant sibling at level {redundant}: native (expanded paths) {native}, paths {p}, union walk {u}");
    assert!(p && u, "both walks ignore a sibling that is computed from another query");
    let changes: [(&str, Change); 5] = [
        ("opened cell", &cell),
        ("sent sibling of a round 0 path", &sibling),
        ("highest sent sibling of a round 0 path", &top_sibling),
        ("sent sibling of a codeword path", &cw_sibling),
        ("opened codeword value", &cw_value),
    ];
    for (name, change) in changes {
        let mut changed = proof.clone();
        change(&mut changed, &mut []);
        let native = natively_accepted(&params, &vk, &changed);
        let (p, u) = (verdict(change, false), verdict(change, true));
        eprintln!("{name}: native {native}, paths {p}, union walk {u}");
        assert!(!native && !p && !u, "{name}: refused by all three");
    }
}
