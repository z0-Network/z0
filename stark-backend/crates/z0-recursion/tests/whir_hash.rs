//! The hashing side of WHIR: leaf hashes, coset compression, Merkle paths and their binding to
//! the query indices and commitments, on the openings of a real proof. The digests computed in
//! the AIRs lead to the commitments the native verifier read from the transcript.

use std::sync::{Arc, OnceLock};

use openvm_stark_backend::{
    MerkleLeaf,
    hasher::MerkleHasher,
    hasher_p24::p24_merkle_hasher,
    p3_field::{PrimeCharacteristicRing, PrimeField32},
    proof::{Proof, WhirProof},
    prover::{AirProvingContext, ColMajorMatrix, CpuColMajorBackend, ProvingContext},
    test_utils::{
        dummy_airs::interaction::dummy_interaction_air::{DummyInteractionChip, DummyInteractionData},
        InteractionsFixture11, TestFixture,
    },
    verifier::verify,
    AirRef, StarkEngine, SystemParams, TranscriptHistory,
};
use openvm_stark_sdk::config::pq::{p24_perm, pq_app_params, P24DuplexSpongeRecorder, Pq128InnerConfig, PqRefEngine};
use p3_baby_bear::BabyBear;
use rand::{rngs::StdRng, Rng, SeedableRng};
use z0_recursion::{
    ef10::{coeffs, D},
    merkle::{merkle_rows, merkle_trace, Digest, MerklePathAir},
    transcript::{transcript_rows, transcript_trace, TranscriptAir},
    whir::{whir_witness, WhirLayout},
    whir_hash::{
        bind_trace, commit_trace, leaf_bind_trace, leaf_hash_trace, leaf_rows, node_trace, top_trace, BindAir, CommitAir, CosetOpening, HashBase,
        HashPlan, LeafBindAir, LeafHashAir, NodeAir, TopAir, ROWS_PER_NODE,
    },
};

type SC = Pq128InnerConfig;
const TRANSCRIPT_BUS: u16 = 3;
const VALUE_BUS: u16 = 8;
const INDEX_BUS: u16 = 10;
const CELL_BUS: u16 = 12;
const DIGEST_BUS: u16 = 17;
const ROOT_BUS: u16 = 18;
const COMMIT_BUS: u16 = 19;
/// Queries per round covered by the circuit test.
const QUERIES: usize = 6;

fn log2_rows(n: usize) -> usize {
    n.max(1).next_power_of_two().trailing_zeros() as usize
}

#[test]
fn leaf_and_node_traces_equal_the_native_hasher() {
    let hasher = p24_merkle_hasher();
    let mut rng = StdRng::seed_from_u64(5);
    let mut random = |n: usize| -> Vec<BabyBear> { (0..n).map(|_| BabyBear::from_u32(rng.random_range(0..2_013_265_921))).collect() };
    let mut inputs: Vec<Vec<BabyBear>> = (1..=20).map(&mut random).collect();
    inputs.push(random(D));
    inputs.push(random(33));
    let (_, digests) = leaf_hash_trace(&inputs, log2_rows(inputs.iter().map(|i| i.len().div_ceil(8)).sum()));
    for (input, digest) in inputs.iter().zip(&digests) {
        assert_eq!(*digest, hasher.hash_slice(input));
    }
    let nodes: Vec<(Digest, Digest)> = digests.chunks_exact(2).map(|c| (c[0], c[1])).collect();
    let (_, out) = node_trace(&nodes, log2_rows(nodes.len() * ROWS_PER_NODE));
    for ((l, r), d) in nodes.iter().zip(&out) {
        assert_eq!(*d, hasher.compress(*l, *r));
    }
}

struct Native {
    params: SystemParams,
    proof: Proof<SC>,
    is_sample: Vec<bool>,
    values: Vec<BabyBear>,
}

/// A plain proof in every build, as node proofs are. A build that hides Merkle leaves salts them in
/// plain proofs too; the openings below carry the proof's salts.
fn native() -> &'static Native {
    static NATIVE: OnceLock<Native> = OnceLock::new();
    NATIVE.get_or_init(|| {
        let params = pq_app_params(16).unwrap().with_plain();
        let engine = PqRefEngine::<SC>::new(params.clone());
        let (vk, proof) = InteractionsFixture11.keygen_and_prove(&engine);
        let mut recorder = P24DuplexSpongeRecorder::from(p24_perm());
        verify(engine.config(), &vk, &proof, &mut recorder).expect("native verification");
        let log = recorder.into_log();
        Native { params, proof, is_sample: log.samples().to_vec(), values: log.values().to_vec() }
    })
}

/// The salt of query `q` of commitment `tree`: the proof's in a build that hides Merkle leaves.
#[cfg(feature = "zk-inner")]
fn initial_salt(wp: &WhirProof<SC>, tree: usize, q: usize) -> Vec<BabyBear> {
    wp.initial_round_salts.get(tree).and_then(|s| s.get(q)).cloned().unwrap_or_default()
}

#[cfg(not(feature = "zk-inner"))]
fn initial_salt(_: &WhirProof<SC>, _: usize, _: usize) -> Vec<BabyBear> {
    Vec::new()
}

/// The salt of query `q` of the codeword of WHIR round `round + 1`.
#[cfg(feature = "zk-inner")]
fn codeword_salt(wp: &WhirProof<SC>, round: usize, q: usize) -> Vec<BabyBear> {
    wp.codeword_salts.get(round).and_then(|s| s.get(q)).map_or_else(Vec::new, |s| s.iter().flat_map(|&x| coeffs(x)).collect())
}

#[cfg(not(feature = "zk-inner"))]
fn codeword_salt(_: &WhirProof<SC>, _: usize, _: usize) -> Vec<BabyBear> {
    Vec::new()
}

#[derive(Clone, Copy, PartialEq)]
enum Tamper {
    None,
    /// One opened cell differs (consistently in the hash and on the cell bus).
    Cell,
    /// One opened codeword value differs (consistently in the hash and on the value bus).
    Value,
    /// A path is taken at another index than the sampled one.
    Index,
    /// Two queries of a round trade their openings (each walk is consistent, the sampled
    /// indices are not).
    Swap,
    /// A node takes its two children in the other order.
    Order,
    /// A query digest the walk computes is given as a sent sibling instead.
    Sibling,
    /// As `Sibling`, with every node above rehashed: only the root differs from the commitment.
    SiblingRehashed,
    /// A child statement offered once more than it is taken.
    Uses,
    /// The commitment a tree is checked against is not the one in the transcript.
    Root,
    /// Two queries of a round sampled at one index (accepted).
    Duplicate,
    /// As `Duplicate`, with different data in the second opening.
    DuplicateChanged,
    /// The second query opens the coset of the first, whose sampled index differs.
    Merged,
}

struct HashFixture {
    native: &'static Native,
    union: bool,
    cosets: Vec<CosetOpening>,
    plan: HashPlan,
    /// Transcript position of every commitment (initial commitments, then folded codewords).
    t_commit: Vec<usize>,
    commits: Vec<Digest>,
    /// `(round, query, index)` as sampled.
    indices: Vec<(usize, usize, u32)>,
}

impl HashFixture {
    fn new(tamper: Tamper) -> Self {
        Self::walk(tamper, false)
    }

    fn walk(tamper: Tamper, union: bool) -> Self {
        let native = native();
        let layout = WhirLayout::new(&native.params);
        let whir_start = native.values.len() - layout.len();
        let whir = whir_witness::<SC>(
            &native.params,
            &layout,
            &native.proof.whir_proof,
            &native.proof.stacking_proof.stacking_openings,
            &native.values[whir_start..],
        );
        let wp = &native.proof.whir_proof;
        let initial = wp.initial_round_opened_rows.len();
        let mut cosets = Vec::new();
        let mut indices = Vec::new();
        for (r, round) in whir.rounds.iter().enumerate() {
            for q in 0..QUERIES {
                let index = round.queries[q].index as u32;
                indices.push((r, q, index));
                if r == 0 {
                    for tree in 0..initial {
                        cosets.push(CosetOpening {
                            round: 0,
                            query: q,
                            tree,
                            commit: tree,
                            leaves: wp.initial_round_opened_rows[tree][q].clone(),
                            salt: initial_salt(wp, tree, q),
                            index,
                            siblings: wp.initial_round_merkle_proofs[tree][q].clone(),
                        });
                    }
                } else {
                    cosets.push(CosetOpening {
                        round: r,
                        query: q,
                        tree: 0,
                        commit: initial + r - 1,
                        leaves: wp.codeword_opened_values[r - 1][q].iter().map(|v| coeffs(*v).to_vec()).collect(),
                        salt: codeword_salt(wp, r - 1, q),
                        index,
                        siblings: wp.codeword_merkle_proofs[r - 1][q].clone(),
                    });
                }
            }
        }
        // The commitments: the roots the untampered openings lead to, found in the transcript.
        let honest = HashPlan::new(&cosets, MerkleLeaf::Row);
        let trees = initial + whir.rounds.len() - 1;
        let mut commits = vec![[BabyBear::ZERO; 16]; trees];
        for (c, root) in cosets.iter().zip(&honest.roots) {
            commits[c.commit] = *root;
        }
        let t_commit: Vec<usize> = commits
            .iter()
            .map(|root| {
                (0..native.values.len() - 16)
                    .find(|&t| native.values[t..t + 16] == root[..] && native.is_sample[t..t + 16].iter().all(|&s| !s))
                    .expect("the root is a commitment observed by the native verifier")
            })
            .collect();
        for r in 1..whir.rounds.len() {
            assert_eq!(t_commit[initial + r - 1], whir_start + layout.rounds[r - 1].commit_z0_y0.unwrap().0);
        }
        assert_eq!(commits[0], native.proof.common_main_commit);
        // Round 1 has one tree: its queries are the cosets `first + q`.
        let first = cosets.iter().position(|c| c.round == 1).unwrap();
        let at = |q: usize| first + q;
        match tamper {
            Tamper::Cell => cosets[0].leaves[3][0] += BabyBear::ONE,
            Tamper::Value => cosets.last_mut().unwrap().leaves[5][7] += BabyBear::ONE,
            Tamper::Index => cosets[1].index ^= 1,
            Tamper::Swap => {
                let (a, b) = (cosets[at(0)].clone(), cosets[at(1)].clone());
                assert_ne!(a.index, b.index);
                (cosets[at(0)].leaves, cosets[at(0)].index, cosets[at(0)].siblings) = (b.leaves, b.index, b.siblings);
                (cosets[at(1)].leaves, cosets[at(1)].index, cosets[at(1)].siblings) = (a.leaves, a.index, a.siblings);
            }
            Tamper::Duplicate | Tamper::DuplicateChanged | Tamper::Merged => {
                let src = cosets[at(0)].clone();
                let dst = &mut cosets[at(1)];
                dst.leaves = src.leaves;
                dst.salt = src.salt;
                dst.index = src.index;
                dst.siblings = src.siblings;
                if tamper == Tamper::DuplicateChanged {
                    dst.leaves[2][3] += BabyBear::ONE;
                }
                if tamper != Tamper::Merged {
                    let i = indices.iter().position(|&(r, q, _)| r == 1 && q == 1).unwrap();
                    indices[i].2 = src.index;
                }
            }
            _ => {}
        }
        let mut plan = if union { HashPlan::union_at(&cosets, MerkleLeaf::Row, HashBase::default()) } else { HashPlan::new(&cosets, MerkleLeaf::Row) };
        let mut commits = commits;
        match tamper {
            Tamper::Order => {
                let k = plan.top_nodes.iter().position(|n| n.left_uses > 0 && n.right_uses > 0).expect("a node with two computed children");
                let n = &mut plan.top_nodes[k];
                (n.left, n.right, n.left_uses, n.right_uses) = (n.right, n.left, n.right_uses, n.left_uses);
            }
            Tamper::Sibling | Tamper::SiblingRehashed => {
                assert!(union);
                let k = plan.top_shape.iter().zip(&plan.top_nodes).position(|(s, n)| s.1 == 1 && n.left_uses > 0).expect("a query digest");
                plan.top_nodes[k].left[0] += BabyBear::ONE;
                plan.top_nodes[k].left_uses = 0;
                if tamper == Tamper::SiblingRehashed {
                    rehash_up(&mut plan, k);
                }
            }
            Tamper::Uses => {
                let k = plan.top_nodes.iter().position(|n| n.left_uses > 0).unwrap();
                plan.top_nodes[k].left_uses += 1;
            }
            Tamper::Root => commits[0][0] += BabyBear::ONE,
            _ => {}
        }
        Self { native, union, cosets, plan, t_commit, commits, indices }
    }

    fn lookups(&self) -> Vec<u32> {
        let mut k = vec![0u32; self.native.values.len()];
        for &t in &self.t_commit {
            for i in 0..16 {
                k[t + i] += 1;
            }
        }
        k
    }

    fn transcript_log_rows(&self) -> usize {
        log2_rows(transcript_rows(&self.native.is_sample).len())
    }

    fn depths(&self) -> Vec<usize> {
        self.plan.paths.iter().map(|p| p.siblings.len()).collect()
    }


    /// The algebra's side: the cells (initial-round batching) and values (fold AIR) it receives,
    /// and the query indices it offers.
    fn outside(&self) -> [DummyInteractionChip<SC>; 3] {
        let mut cells: Vec<Vec<u32>> = Vec::new();
        let mut values: Vec<Vec<u32>> = Vec::new();
        for (shape, input) in self.plan.leaf_shapes.iter().zip(&self.plan.leaf_inputs) {
            cells.extend(shape.cell_messages(input).iter().map(|&(q, t, pos, x)| vec![q as u32, t as u32, pos as u32, x.as_canonical_u32()]));
            for (r, q, j, v) in shape.value_messages(input) {
                values.push([vec![r as u32, q as u32, j as u32], v.iter().map(|x| x.as_canonical_u32()).collect()].concat());
            }
        }
        let trees_of = |r: usize, q: usize| self.plan.bindings.iter().filter(|b| b.round == r && b.query == q).count() as u32;
        let index: Vec<Vec<u32>> = self.indices.iter().map(|&(r, q, i)| vec![r as u32, q as u32, i]).collect();
        let index_count: Vec<u32> = self.indices.iter().map(|&(r, q, _)| trees_of(r, q)).collect();
        let chip = |bus: u16, count: Option<Vec<u32>>, mut fields: Vec<Vec<u32>>| {
            let width = fields[0].len();
            let mut count = count.unwrap_or_else(|| vec![1; fields.len()]);
            let n = fields.len().next_power_of_two();
            fields.resize(n, vec![0; width]);
            count.resize(n, 0);
            let mut c = DummyInteractionChip::new_without_partition(width, false, bus);
            c.load_data(DummyInteractionData { count, fields });
            c
        };
        [chip(CELL_BUS, None, cells), chip(VALUE_BUS, None, values), chip(INDEX_BUS, Some(index_count), index)]
    }
}

impl TestFixture<SC> for HashFixture {
    fn airs(&self) -> Vec<AirRef<SC>> {
        let p = &self.plan;
        let mut airs: Vec<AirRef<SC>> = vec![
            Arc::new(TranscriptAir::new(TRANSCRIPT_BUS, &self.native.is_sample, &self.lookups(), self.transcript_log_rows())),
            Arc::new(LeafHashAir::new(CELL_BUS, VALUE_BUS, DIGEST_BUS, &p.leaf_shapes, log2_rows(leaf_rows(&p.leaf_shapes)))),
            Arc::new(NodeAir::new(DIGEST_BUS, &p.nodes, log2_rows(p.nodes.len() * ROWS_PER_NODE))),
            Arc::new(CommitAir::new(TRANSCRIPT_BUS, COMMIT_BUS, &self.t_commit, &p.commit_lookups, &p.depths)),
            Arc::new(TopAir::new(COMMIT_BUS, &p.top_shape, log2_rows(p.top_shape.len() * ROWS_PER_NODE))),
        ];
        if self.union {
            airs.push(Arc::new(LeafBindAir::new_at(DIGEST_BUS, INDEX_BUS, COMMIT_BUS, &p.bindings, &p.path_leaf_ids, HashBase::default())));
        } else {
            airs.push(Arc::new(MerklePathAir::with_leaf_ids(DIGEST_BUS, ROOT_BUS, &self.depths(), &p.path_leaf_ids, log2_rows(merkle_rows(&self.depths())))));
            airs.push(Arc::new(BindAir::new(ROOT_BUS, INDEX_BUS, COMMIT_BUS, &p.bindings)));
        }
        // A coset leaf leaves no coset nodes.
        if p.nodes.is_empty() {
            airs.remove(2);
        }
        airs.extend(self.outside().iter().map(|c| c.air()));
        airs
    }

    fn generate_proving_ctx(&self) -> ProvingContext<CpuColMajorBackend<SC>> {
        let p = &self.plan;
        let mut traces = vec![
            transcript_trace(&self.native.is_sample, &self.native.values, self.transcript_log_rows()).0,
            leaf_hash_trace(&p.leaf_inputs, log2_rows(leaf_rows(&p.leaf_shapes))).0,
            node_trace(&p.node_inputs, log2_rows(p.nodes.len() * ROWS_PER_NODE)).0,
            commit_trace(&self.commits),
            top_trace(&p.top_nodes, log2_rows(p.top_shape.len() * ROWS_PER_NODE)),
        ];
        if self.union {
            traces.push(leaf_bind_trace(&p.bound));
        } else {
            traces.push(merkle_trace(&p.paths, log2_rows(merkle_rows(&self.depths()))).0);
            traces.push(bind_trace(&p.bound));
        }
        if p.nodes.is_empty() {
            traces.remove(2);
        }
        let mut per_air: Vec<(usize, AirProvingContext<CpuColMajorBackend<SC>>)> = traces
            .iter()
            .enumerate()
            .map(|(i, t)| (i, AirProvingContext::simple(ColMajorMatrix::from_row_major(t), vec![])))
            .collect();
        for (i, c) in self.outside().iter().enumerate() {
            per_air.push((traces.len() + i, c.generate_proving_ctx()));
        }
        ProvingContext::new(per_air)
    }
}

#[test]
fn openings_of_a_real_proof_hash_to_its_commitments() {
    let fx = HashFixture::new(Tamper::None);
    // Every path of the plan ends in the commitment of its tree.
    for (b, root) in fx.plan.bindings.iter().zip(&fx.plan.roots) {
        assert_eq!(*root, fx.commits[b.tree]);
    }
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(18).unwrap()));
    let (vk, proof) = fx.keygen_and_prove(&engine);
    engine.verify(&vk, &proof).expect("the hashing circuit verifies");
    let p = &fx.plan;
    println!(
        "hashing side, {} cosets of {} leaves: {} leaf, {} node and {} path permutations ({} trees)",
        fx.cosets.len(),
        fx.cosets[0].leaves.len(),
        leaf_rows(&p.leaf_shapes),
        p.nodes.len() * ROWS_PER_NODE,
        merkle_rows(&fx.depths()),
        fx.commits.len()
    );
}

fn accepted(tamper: Tamper) -> bool {
    accepted_walk(tamper, false)
}

fn accepted_walk(tamper: Tamper, union: bool) -> bool {
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(pq_app_params(18).unwrap()));
    let fx = HashFixture::walk(tamper, union);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (vk, proof) = fx.keygen_and_prove(&engine);
        engine.verify(&vk, &proof).is_ok()
    }));
    matches!(result, Ok(true))
}

/// The algebra and the hashes see the same (wrong) data, the index is the sampled one: only the
/// root differs from the commitment.
#[test]
fn a_changed_opening_does_not_reach_the_commitment() {
    assert!(!accepted(Tamper::Cell));
    assert!(!accepted(Tamper::Value));
}

#[test]
fn a_path_at_another_index_is_refused() {
    assert!(!accepted(Tamper::Index));
}

/// After a change of top node `k`: the nodes above it take its new digest, up to the root.
fn rehash_up(plan: &mut HashPlan, k: usize) {
    let hasher = p24_merkle_hasher();
    let (tree, mut level) = plan.top_shape[k];
    let mut idx = plan.top_nodes[k].idx;
    let mut digest = hasher.compress(plan.top_nodes[k].left, plan.top_nodes[k].right);
    loop {
        let mut next = None;
        for (s, n) in plan.top_shape.iter().zip(plan.top_nodes.iter_mut()) {
            if *s == (tree, level + 1) && n.idx == idx >> 1 {
                if idx & 1 == 0 {
                    n.left = digest;
                } else {
                    n.right = digest;
                }
                next = Some(hasher.compress(n.left, n.right));
            }
        }
        let Some(d) = next else { break };
        (digest, idx, level) = (d, idx >> 1, level + 1);
    }
}

#[test]
fn union_walk_of_a_real_proof_reaches_the_commitments() {
    let paths = HashFixture::new(Tamper::None);
    let fx = HashFixture::walk(Tamper::None, true);
    assert!(fx.plan.paths.is_empty());
    assert_eq!(fx.plan.roots, paths.plan.roots);
    // Every node of the walk is the node the paths pass at its position.
    let hasher = p24_merkle_hasher();
    let mut on_paths = std::collections::HashMap::new();
    for (g, c) in fx.cosets.iter().enumerate() {
        let mut cur = fx.plan.bound[g].2;
        assert_eq!(cur, paths.plan.paths[g].leaf);
        for (l, s) in c.siblings.iter().enumerate() {
            let i = c.index >> l;
            cur = if i & 1 == 0 { hasher.compress(cur, *s) } else { hasher.compress(*s, cur) };
            on_paths.insert((c.commit, l + 1, i >> 1), cur);
        }
    }
    for ((tree, level), n) in fx.plan.top_shape.iter().zip(&fx.plan.top_nodes) {
        assert_eq!(on_paths.get(&(*tree, *level, n.idx)), Some(&hasher.compress(n.left, n.right)));
    }
    assert!(accepted_walk(Tamper::None, true));
    println!(
        "{} cosets: paths {} + tops {} permutations, union walk {}",
        fx.cosets.len(),
        merkle_rows(&paths.depths()),
        paths.plan.top_shape.len() * ROWS_PER_NODE,
        fx.plan.top_shape.len() * ROWS_PER_NODE
    );
}

#[test]
fn union_walk_refuses_a_wrong_leaf_index_or_root() {
    for t in [Tamper::Cell, Tamper::Value, Tamper::Index, Tamper::Root] {
        assert!(!accepted_walk(t, true));
    }
}

#[test]
fn union_walk_refuses_swapped_positions() {
    assert!(!accepted_walk(Tamper::Swap, true));
    assert!(!accepted_walk(Tamper::Order, true));
    assert!(!accepted_walk(Tamper::Swap, false));
}

#[test]
fn union_walk_refuses_a_sibling_for_a_computed_node() {
    assert!(!accepted_walk(Tamper::Sibling, true));
    assert!(!accepted_walk(Tamper::SiblingRehashed, true));
    assert!(!accepted_walk(Tamper::Uses, true));
}

#[test]
fn union_walk_on_duplicate_queries() {
    assert!(accepted_walk(Tamper::Duplicate, true));
    assert!(accepted_walk(Tamper::Duplicate, false));
    assert!(!accepted_walk(Tamper::DuplicateChanged, true));
    assert!(!accepted_walk(Tamper::Merged, true));
    assert!(!accepted_walk(Tamper::Merged, false));
}

#[test]
fn union_tops_are_cut_into_power_of_two_tables() {
    use z0_recursion::circuit::top_parts;
    let heights = |nodes: usize| -> Vec<usize> { top_parts(nodes, true).iter().map(|r| (r.len() * ROWS_PER_NODE).next_power_of_two()).collect() };
    assert_eq!(heights(57_120 / 4), [32_768, 16_384, 8_192]);
    assert_eq!(heights(50_540 / 4), [32_768, 16_384, 2_048]);
    assert_eq!(heights(16_384 / 4), [16_384]);
    assert_eq!(heights(60_000 / 4), [65_536]);
    assert_eq!(top_parts(57_120 / 4, false), [0..57_120 / 4]);
    for nodes in 1..3000 {
        let parts = top_parts(nodes, true);
        assert_eq!(parts.first().unwrap().start, 0);
        assert_eq!(parts.last().unwrap().end, nodes);
        assert!(parts.windows(2).all(|w| w[0].end == w[1].start));
    }
}
