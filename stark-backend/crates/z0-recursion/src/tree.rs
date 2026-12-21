//! Trees over proofs as a library: the parameters of node and root proofs, the provers of a tree
//! over proofs of one shape ([`prove_tree`]) or of several ([`prove_mixed_tree`]), the root keys
//! per depth ([`root_keys`]) and native root keys that verify root proofs from their bytes.
//!
//! Node and root parameters follow from a circuit's size, which depends only on its shape, so
//! the keys of a depth are the same for every tree of that depth.

use openvm_stark_backend::{
    codec::{Decode, Encode},
    keygen::types::MultiStarkVerifyingKey,
    p3_matrix::Matrix,
    proof::Proof,
    soundness::pq::PqTarget,
    MerkleLeaf, StarkEngine, SystemParams, WhirProximityStrategy,
};
use openvm_stark_sdk::config::pq::{pq_system_params, PqRefEngine, PQ_WHIR_MAX_LOG_FINAL_POLY_LEN};
use p3_baby_bear::BabyBear;

use crate::{
    circuit::{Circuit, Node, Options, UniformNode, VerifierCircuit, SC},
    digest::tree_depth,
    mixed::MixedKeys,
    root::RootKeys,
    MAX_CONSTRAINT_DEGREE,
};

pub type Vk = MultiStarkVerifyingKey<SC>;

/// The parameters of a tree's node and root proofs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeParams {
    pub fan_in: usize,
    pub l_skip: usize,
    pub k_whir: usize,
    /// Stacked height, rate and list multiplicity (0: unique decoding) of node proofs.
    pub node_log_height: usize,
    pub node_log_blowup: usize,
    pub node_list_m: usize,
    pub root_log_height: usize,
    pub root_log_blowup: usize,
    pub root_list_m: usize,
    pub opts: Options,
}

impl TreeParams {
    /// Epoch roots: fan-in 4, nodes at rate 1/4 with list decoding at multiplicity 4 and stacked
    /// height 2^22, the root at rate 1/16, list multiplicity 4, height 2^20, cosets of 2^3.
    pub const EPOCH: Self = Self {
        fan_in: 4,
        l_skip: 4,
        k_whir: 3,
        node_log_height: 22,
        node_log_blowup: 2,
        node_list_m: 4,
        root_log_height: 20,
        root_log_blowup: 4,
        root_list_m: 4,
        opts: Options { digest: true, lanes: true, fuse: true, split_transcript: true, zk_nodes: false, union: true },
    };

    fn sized(&self, cells: usize, log_height: usize, log_blowup: usize, list_m: usize) -> SystemParams {
        let w_stack = (cells >> log_height).next_power_of_two().max(64) * 2;
        let logup = pq_system_params(PqTarget::QROM_128, 2, self.l_skip, log_height - self.l_skip, w_stack, MAX_CONSTRAINT_DEGREE).logup;
        let proximity = match list_m {
            0 => WhirProximityStrategy::UniqueDecoding,
            m => WhirProximityStrategy::ListDecoding { m },
        };
        let p = SystemParams::new(
            log_blowup,
            self.l_skip,
            log_height - self.l_skip,
            w_stack,
            PQ_WHIR_MAX_LOG_FINAL_POLY_LEN,
            0,
            0,
            proximity,
            PqTarget::QROM_128.required_rbr_bits().ceil() as usize,
            logup,
            MAX_CONSTRAINT_DEGREE,
            0,
            self.k_whir,
        )
        .with_leaf(MerkleLeaf::Coset);
        self.opts.node_params(p)
    }

    /// Parameters of a leaf or node circuit of `cells` main cells.
    pub fn node_params(&self, cells: usize) -> SystemParams {
        self.sized(cells, self.node_log_height, self.node_log_blowup, self.node_list_m)
    }

    /// Parameters of a root circuit of `cells` main cells.
    pub fn root_params(&self, cells: usize) -> SystemParams {
        self.sized(cells, self.root_log_height, self.root_log_blowup, self.root_list_m)
    }
}

/// A proof with the parameters and key it verifies under.
#[derive(Clone)]
pub struct Proven {
    pub params: SystemParams,
    pub vk: Vk,
    pub proof: Proof<SC>,
}

impl Proven {
    pub fn public_values(&self) -> Vec<BabyBear> {
        self.proof.public_values.concat()
    }

    pub fn bytes(&self) -> Vec<u8> {
        self.proof.encode_to_vec().expect("a proof encodes")
    }
}

/// A root proof and the depth of the tree under it.
#[derive(Clone)]
pub struct RootProof {
    pub depth: usize,
    pub count: usize,
    pub root: Proven,
}

fn circuit_cells(traces: &[(&'static str, openvm_stark_backend::p3_matrix::dense::RowMajorMatrix<BabyBear>)]) -> usize {
    traces.iter().map(|(_, t)| t.width() * t.height()).sum()
}

fn leaf_cells(c: &VerifierCircuit<SC>) -> usize {
    circuit_cells(&c.traces())
}

fn prove_with<E: StarkEngine<SC = SC>>(fx: &impl Circuit<SC>, params: SystemParams) -> Proven {
    let engine = E::new(params.clone());
    let (vk, proof) = fx.keygen_and_prove(&engine);
    Proven { params, vk, proof }
}

/// The leaf circuit over `proof` under `vk`, proved as a node.
pub fn prove_leaf<E: StarkEngine<SC = SC>>(tp: &TreeParams, vk: &Vk, proof: Proof<SC>) -> Proven {
    let fx = VerifierCircuit::<SC>::from_proof(vk, proof, &tp.opts);
    let params = tp.node_params(leaf_cells(&fx));
    prove_with::<E>(&fx, params)
}

/// A uniform node over `children` (proofs of one key), padded to the fan-in with the last.
pub fn prove_node<E: StarkEngine<SC = SC>>(tp: &TreeParams, children: &[&Proven]) -> Proven {
    let last = children[children.len() - 1];
    let list: Vec<(&Vk, Proof<SC>)> = (0..tp.fan_in).map(|i| children.get(i).copied().unwrap_or(last)).map(|c| (&c.vk, c.proof.clone())).collect();
    let fx = UniformNode::<SC>::new(list, &tp.opts);
    let cells = leaf_cells(&fx.children[0]) * fx.children.len();
    prove_with::<E>(&fx, tp.node_params(cells))
}

/// Levels of uniform nodes over `level` until one proof is left.
fn prove_levels<E: StarkEngine<SC = SC>>(tp: &TreeParams, mut level: Vec<Proven>) -> Proven {
    while level.len() > 1 {
        level = level.chunks(tp.fan_in).map(|g| prove_node::<E>(tp, &g.iter().collect::<Vec<_>>())).collect();
    }
    level.pop().expect("a tree of at least one proof")
}

/// `top` lifted by `levels` nodes over copies of itself.
fn lift<E: StarkEngine<SC = SC>>(tp: &TreeParams, mut top: Proven, levels: usize) -> Proven {
    for _ in 0..levels {
        top = prove_node::<E>(tp, &[&top]);
    }
    top
}

/// The root circuit over `top`, binding `count`.
pub fn prove_root<E: StarkEngine<SC = SC>>(tp: &TreeParams, top: &Proven, count: usize) -> Proven {
    let fx = VerifierCircuit::<SC>::from_proof(&top.vk, top.proof.clone(), &tp.opts).as_root(count);
    let params = tp.root_params(leaf_cells(&fx));
    prove_with::<E>(&fx, params)
}

/// The root over `proofs`, all under `vk`, in order: a leaf per proof, levels of
/// `tp.fan_in`, the root. Its public values are `digest::root_statement` of the proofs'.
pub fn prove_tree<E: StarkEngine<SC = SC>>(tp: &TreeParams, vk: &Vk, proofs: Vec<Proof<SC>>) -> RootProof {
    let count = proofs.len();
    let depth = tree_depth(count, tp.fan_in);
    let leaves: Vec<Proven> = proofs.into_iter().map(|p| prove_leaf::<E>(tp, vk, p)).collect();
    let top = prove_levels::<E>(tp, leaves);
    RootProof { depth, count, root: prove_root::<E>(tp, &top, count) }
}

/// A proof shape of a mixed tree: its key and the dummy proof that stands in when an epoch has
/// none of that shape.
pub struct Shape<'a> {
    pub vk: &'a Vk,
    pub dummy: &'a Proof<SC>,
}

/// The root over proofs of several shapes, `(shape, proof)` in block order (`mixed`). Its
/// public values are `mixed::mixed_statement` of the proofs'.
pub fn prove_mixed_tree<E: StarkEngine<SC = SC>>(tp: &TreeParams, shapes: &[Shape], proofs: Vec<(usize, Proof<SC>)>) -> RootProof {
    assert!(shapes.len() > 1, "a mixed tree has two shapes or more");
    let count = proofs.len();
    let mut groups: Vec<Vec<Proof<SC>>> = vec![Vec::new(); shapes.len()];
    for (s, p) in proofs {
        groups[s].push(p);
    }
    let depth = groups.iter().filter(|g| !g.is_empty()).map(|g| tree_depth(g.len(), tp.fan_in)).max().expect("a tree of at least one proof");
    let tops: Vec<Proven> = groups
        .into_iter()
        .zip(shapes)
        .map(|(g, s)| {
            let g = if g.is_empty() { vec![s.dummy.clone()] } else { g };
            let natural = tree_depth(g.len(), tp.fan_in);
            let leaves = g.into_iter().map(|p| prove_leaf::<E>(tp, s.vk, p)).collect();
            lift::<E>(tp, prove_levels::<E>(tp, leaves), depth - natural)
        })
        .collect();
    let top = prove_joining::<E>(tp, tops);
    RootProof { depth, count, root: prove_root::<E>(tp, &top, count) }
}

/// Levels of joining nodes over the subtree tops, in shape order.
fn prove_joining<E: StarkEngine<SC = SC>>(tp: &TreeParams, mut level: Vec<Proven>) -> Proven {
    loop {
        level = level
            .chunks(tp.fan_in)
            .map(|g| {
                let fx = Node::<SC>::joining(g.iter().map(|c| (&c.vk, c.proof.clone())).collect(), &tp.opts);
                let cells = fx.children.iter().map(leaf_cells).sum::<usize>() + circuit_cells(&fx.hash_traces());
                prove_with::<E>(&fx, tp.node_params(cells))
            })
            .collect();
        if level.len() == 1 {
            return level.pop().unwrap();
        }
    }
}

/// The root keys of depths `0..=max_depth` for proofs of `vk`, built from one `sample` proof:
/// keys depend on shapes only, so each level proves one node over copies of the level below.
pub fn root_keys<E: StarkEngine<SC = SC>>(tp: &TreeParams, vk: &Vk, sample: Proof<SC>, max_depth: usize) -> Vec<(SystemParams, Vk)> {
    let mut top = prove_leaf::<E>(tp, vk, sample);
    let mut keys = Vec::with_capacity(max_depth + 1);
    for depth in 0..=max_depth {
        if depth > 0 {
            top = prove_node::<E>(tp, &[&top]);
        }
        keys.push(root_key(tp, &top));
    }
    keys
}

/// The root keys of depths `0..=max_depth` of a mixed tree over `shapes`, built from their
/// dummies.
pub fn mixed_root_keys<E: StarkEngine<SC = SC>>(tp: &TreeParams, shapes: &[Shape], max_depth: usize) -> Vec<(SystemParams, Vk)> {
    let mut tops: Vec<Proven> = shapes.iter().map(|s| prove_leaf::<E>(tp, s.vk, s.dummy.clone())).collect();
    let mut keys = Vec::with_capacity(max_depth + 1);
    for depth in 0..=max_depth {
        if depth > 0 {
            tops = tops.iter().map(|t| prove_node::<E>(tp, &[t])).collect();
        }
        keys.push(root_key(tp, &prove_joining::<E>(tp, tops.clone())));
    }
    keys
}

/// The root key over `top`'s key (keygen only).
fn root_key(tp: &TreeParams, top: &Proven) -> (SystemParams, Vk) {
    let fx = VerifierCircuit::<SC>::from_proof(&top.vk, top.proof.clone(), &tp.opts).as_root(1);
    let params = tp.root_params(leaf_cells(&fx));
    let (_, vk) = fx.keygen(&PqRefEngine::<SC>::new(params.clone()));
    (params, vk)
}

/// Verifies `proof` bytes under `key`; the proof's public values on success.
pub fn verify_bytes(key: &(SystemParams, Vk), proof: &[u8]) -> Result<Vec<BabyBear>, String> {
    let proof = Proof::<SC>::decode_from_bytes(proof).map_err(|e| format!("root proof decode: {e:?}"))?;
    let engine = PqRefEngine::<SC>::new(key.0.clone());
    let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.verify(&key.1, &proof).map_err(|e| format!("{e:?}"))));
    match ok {
        Ok(Ok(_)) => Ok(proof.public_values.concat()),
        Ok(Err(e)) => Err(format!("root proof refused: {e}")),
        Err(_) => Err("root proof refused".into()),
    }
}

/// Root keys of one shape, per depth.
pub struct NativeRootKeys {
    pub fan_in: usize,
    pub leaf_len: usize,
    pub keys: Vec<(SystemParams, Vk)>,
}

impl RootKeys for NativeRootKeys {
    fn fan_in(&self) -> usize {
        self.fan_in
    }

    fn max_depth(&self) -> usize {
        self.keys.len().saturating_sub(1)
    }

    fn leaf_len(&self) -> usize {
        self.leaf_len
    }

    fn verify(&self, depth: usize, proof: &[u8]) -> Result<Vec<BabyBear>, String> {
        verify_bytes(self.keys.get(depth).ok_or("no root key at this depth")?, proof)
    }
}

/// Root keys of a mixed tree, per depth, with the shapes' leaf lengths and dummies.
pub struct NativeMixedKeys {
    pub fan_in: usize,
    pub leaf_lens: Vec<usize>,
    pub dummies: Vec<Vec<BabyBear>>,
    pub keys: Vec<(SystemParams, Vk)>,
}

impl MixedKeys for NativeMixedKeys {
    fn fan_in(&self) -> usize {
        self.fan_in
    }

    fn max_depth(&self) -> usize {
        self.keys.len().saturating_sub(1)
    }

    fn shapes(&self) -> usize {
        self.leaf_lens.len()
    }

    fn leaf_len(&self, shape: usize) -> usize {
        self.leaf_lens[shape]
    }

    fn dummy(&self, shape: usize) -> &[BabyBear] {
        &self.dummies[shape]
    }

    fn verify(&self, depth: usize, proof: &[u8]) -> Result<Vec<BabyBear>, String> {
        verify_bytes(self.keys.get(depth).ok_or("no root key at this depth")?, proof)
    }
}
