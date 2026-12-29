//! Epoch roots over payment proofs: the root key package, the native verifier of a root proof
//! and its prover.
//!
//! A root proves a tree of recursion circuits (`z0_recursion`): a leaf circuit per payment
//! proof, levels of nodes of [`TreeParams::fan_in`] children, and the root circuit, whose public
//! values are `digest::root_statement` of the payments' public values in order. The verifier
//! rebuilds those public values from the statements and contexts it replayed itself
//! ([`z0_ledger::PaymentProofVerifier::public_values`]), so the root attests exactly the
//! entries of the epoch. A tree takes proofs of one leaf key: one root covers payments of one
//! suite and one shape.
//!
//! Root key package: a directory with `manifest.txt`, pinned by its SHA3-512, and the key files.
//! The manifest is `fan-in <n>`, then per payment suite a line `suite <id> <sha3-512 hex of the
//! suite's own manifest>` followed by one line per shape and depth,
//! `<n_in> <n_out> <depth> <sha3-512 hex of the key file> <file>`, depths 0, 1, ... of a shape
//! without a gap. A key file is the `postcard` encoding of the root circuit's verifying key,
//! which holds its parameters. The key of depth `d` verifies roots over `fan_in^(d-1) + 1` to
//! `fan_in^d` payments; it pins the node keys below it and the payment key of the leaves.
//!
//! The [`EpochLeafKey`] of a suite is the digest of its `suite` line: the pin of the payment
//! key package the root keys were built from, which a node compares with its own suite pin.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use openvm_stark_backend::codec::Encode;
use openvm_stark_backend::keygen::types::MultiStarkVerifyingKey;
use openvm_stark_backend::p3_field::{PrimeCharacteristicRing, PrimeField32};
use openvm_stark_backend::p3_matrix::{dense::RowMajorMatrix, Matrix};
use openvm_stark_backend::proof::Proof;
use openvm_stark_backend::prover::DeviceDataTransporter;
use openvm_stark_backend::soundness::pq::PqTarget;
use openvm_stark_backend::{MerkleLeaf, StarkEngine, SystemParams, WhirProximityStrategy};
use openvm_stark_sdk::config::pq::{pq_system_params, PqCpuEngine, PqRefEngine, PQ_WHIR_MAX_LOG_FINAL_POLY_LEN};
use payment_air_zk::payment::Shape;
use payment_air_zk::suite::{decode_vk, encode_vk, sha3_hex, SuiteVerifier};
use sha3::{Digest, Sha3_512};
use z0_ledger::epoch::{decode_context, EpochEntry, EpochLeafKey, EpochRootProver, EpochRootVerifier, PAYMENT};
use z0_ledger::PaymentProofVerifier;
use z0_recursion::circuit::{Circuit, Options, UniformNode, VerifierCircuit, SC};
use z0_recursion::digest::tree_depth;
use z0_recursion::root::{verify_root, RootKeys};
use z0_recursion::MAX_CONSTRAINT_DEGREE;
use z0_relation::Digest64;

pub const MANIFEST: &str = "manifest.txt";

pub type Vk = MultiStarkVerifyingKey<SC>;

type F = openvm_stark_sdk::p3_baby_bear::BabyBear;

/// The parameters of a tree's leaf, node and root proofs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeParams {
    pub fan_in: usize,
    pub l_skip: usize,
    pub k_whir: usize,
    /// Stacked height, rate and list multiplicity (0: unique decoding) of leaf and node proofs.
    pub node_log_height: usize,
    pub node_log_blowup: usize,
    pub node_list_m: usize,
    pub root_log_height: usize,
    pub root_log_blowup: usize,
    pub root_list_m: usize,
    pub opts: Options,
}

impl TreeParams {
    /// Epoch roots: fan-in 4, leaves and nodes at rate 1/4 with list decoding at multiplicity 4
    /// and stacked height 2^22, the root at rate 1/16, multiplicity 4, height 2^20, cosets of 2^3.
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

    fn node_params(&self, cells: usize) -> SystemParams {
        self.sized(cells, self.node_log_height, self.node_log_blowup, self.node_list_m)
    }

    fn root_params(&self, cells: usize) -> SystemParams {
        self.sized(cells, self.root_log_height, self.root_log_blowup, self.root_list_m)
    }
}

/// A proof of the tree with the key it verifies under.
#[derive(Clone)]
pub struct Proven {
    pub vk: Vk,
    pub proof: Proof<SC>,
}

impl Proven {
    pub fn bytes(&self) -> Vec<u8> {
        self.proof.encode_to_vec().expect("a proof encodes")
    }
}

fn cells(traces: &[(&'static str, RowMajorMatrix<F>)]) -> usize {
    traces.iter().map(|(_, t)| t.width() * t.height()).sum()
}

/// Keygen and proof of `fx`. The host copies of the proving key, of the traces and of the
/// children's witnesses are dropped before proving, which is where the memory peaks.
fn prove_with(fx: impl Circuit<SC>, params: SystemParams) -> Proven {
    let engine = PqCpuEngine::<SC>::new(params);
    let (pk, vk) = fx.keygen(&engine);
    let device = engine.device();
    let d_pk = device.transport_pk_to_device(&pk);
    drop(pk);
    let d_ctx = device.transport_proving_ctx_to_device(&fx.proving_ctx());
    drop(fx);
    let proof = engine.prove(&d_pk, d_ctx).expect("a satisfied circuit proves");
    Proven { vk, proof }
}

/// The leaf circuit over the payment proof `proof` under `vk`.
pub fn prove_leaf(tp: &TreeParams, vk: &Vk, proof: Proof<SC>) -> Proven {
    let fx = VerifierCircuit::<SC>::from_proof(vk, proof, &tp.opts);
    let params = tp.node_params(cells(&fx.traces()));
    prove_with(fx, params)
}

/// A node over `children` (proofs of one key), padded to the fan-in with the last.
pub fn prove_node(tp: &TreeParams, children: &[&Proven]) -> Proven {
    let last = children[children.len() - 1];
    let list: Vec<(&Vk, Proof<SC>)> = (0..tp.fan_in).map(|i| children.get(i).copied().unwrap_or(last)).map(|c| (&c.vk, c.proof.clone())).collect();
    let fx = UniformNode::<SC>::new(list, &tp.opts);
    let params = tp.node_params(cells(&fx.children[0].traces()) * fx.children.len());
    prove_with(fx, params)
}

/// The root circuit over the tree's top proof, binding the count of payments.
pub fn prove_root(tp: &TreeParams, top: &Proven, count: usize) -> Proven {
    let fx = VerifierCircuit::<SC>::from_proof(&top.vk, top.proof.clone(), &tp.opts).as_root(count);
    let params = tp.root_params(cells(&fx.traces()));
    prove_with(fx, params)
}

/// The root over `proofs`, all under `vk`, in order.
pub fn prove_tree(tp: &TreeParams, vk: &Vk, proofs: Vec<Proof<SC>>) -> Proven {
    let count = proofs.len();
    assert!(count > 0, "a tree of at least one proof");
    let mut level: Vec<Proven> = proofs.into_iter().map(|p| prove_leaf(tp, vk, p)).collect();
    while level.len() > 1 {
        level = level.chunks(tp.fan_in).map(|g| prove_node(tp, &g.iter().collect::<Vec<_>>())).collect();
    }
    prove_root(tp, &level[0], count)
}

/// The root keys of depths `0..=max_depth` over payments of `vk`, from one `sample` proof:
/// keys depend on the shape only, so each depth proves one node over copies of the one below.
pub fn root_keys(tp: &TreeParams, vk: &Vk, sample: Proof<SC>, max_depth: usize) -> Vec<Vk> {
    let mut top = prove_leaf(tp, vk, sample);
    let mut keys = Vec::with_capacity(max_depth + 1);
    for depth in 0..=max_depth {
        if depth > 0 {
            top = prove_node(tp, &[&top]);
        }
        let fx = VerifierCircuit::<SC>::from_proof(&top.vk, top.proof.clone(), &tp.opts).as_root(1);
        let params = tp.root_params(cells(&fx.traces()));
        keys.push(fx.keygen(&PqRefEngine::<SC>::new(params)).1);
    }
    keys
}

/// The root keys of one payment suite.
pub struct SuiteKeys {
    pub suite: u16,
    /// SHA3-512 of the payment suite's manifest.
    pub leaf_key: Digest64,
    /// Per shape, the root key of each depth from 0.
    pub shapes: Vec<(Shape, Vec<Vk>)>,
}

/// A root key package.
pub struct Package {
    pub fan_in: usize,
    pub suites: Vec<SuiteKeys>,
}

fn hex64(s: &str) -> Option<Digest64> {
    let b = hex::decode(s).ok()?;
    b.try_into().ok()
}

/// The lines of a manifest after checking it against its pin: the fan-in and, per suite, its
/// leaf key and `(shape, depth, key digest, file)` per key.
#[allow(clippy::type_complexity)]
fn read_manifest(dir: &Path, manifest_sha3_512: &str) -> Result<(usize, Vec<(u16, Digest64, Vec<(Shape, usize, String, String)>)>), String> {
    let path = dir.join(MANIFEST);
    let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    if sha3_hex(&bytes) != manifest_sha3_512.trim().to_ascii_lowercase() {
        return Err("root key manifest differs from its pin".into());
    }
    let text = String::from_utf8(bytes).map_err(|_| "root key manifest is not UTF-8")?;
    let mut fan_in = None;
    let mut suites: Vec<(u16, Digest64, Vec<(Shape, usize, String, String)>)> = Vec::new();
    for (k, line) in text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()) {
        let f: Vec<&str> = line.split_whitespace().collect();
        let bad = || format!("root key manifest line {}: `{line}`", k + 1);
        match f.as_slice() {
            ["fan-in", n] if k == 0 => fan_in = Some(n.parse::<usize>().ok().filter(|n| *n > 1).ok_or_else(bad)?),
            ["suite", id, key] if fan_in.is_some() => {
                let id: u16 = id.parse().map_err(|_| bad())?;
                if suites.iter().any(|s| s.0 == id) {
                    return Err(bad());
                }
                suites.push((id, hex64(key).ok_or_else(bad)?, Vec::new()));
            }
            [n_in, n_out, depth, digest, file] => {
                let keys = &mut suites.last_mut().ok_or_else(bad)?.2;
                let shape = Shape::new(n_in.parse().map_err(|_| bad())?, n_out.parse().map_err(|_| bad())?).ok_or_else(bad)?;
                let depth: usize = depth.parse().map_err(|_| bad())?;
                let next = keys.iter().filter(|(s, ..)| *s == shape).count();
                if depth != next || digest.len() != 128 || hex64(digest).is_none() || file.contains('/') || file.contains('\\') || file.starts_with('.') {
                    return Err(bad());
                }
                keys.push((shape, depth, digest.to_ascii_lowercase(), file.to_string()));
            }
            _ => return Err(bad()),
        }
    }
    let fan_in = fan_in.ok_or("root key manifest has no fan-in line")?;
    if suites.is_empty() || suites.iter().any(|s| s.2.is_empty()) {
        return Err("root key manifest lists a suite without keys, or none".into());
    }
    Ok((fan_in, suites))
}

/// Reads the package in `dir`; refuses unless `SHA3-512(manifest.txt) == manifest_sha3_512` and
/// every key file matches its manifest digest.
pub fn read_package(dir: &Path, manifest_sha3_512: &str) -> Result<Package, String> {
    let (fan_in, lines) = read_manifest(dir, manifest_sha3_512)?;
    let mut suites = Vec::with_capacity(lines.len());
    for (suite, leaf_key, keys) in lines {
        let mut shapes: Vec<(Shape, Vec<Vk>)> = Vec::new();
        for (shape, _, digest, file) in keys {
            let bytes = std::fs::read(dir.join(&file)).map_err(|e| format!("{file}: {e}"))?;
            if sha3_hex(&bytes) != digest {
                return Err(format!("root key file {file} differs from its manifest digest"));
            }
            let vk = decode_vk(&bytes).map_err(|e| format!("{file}: {e}"))?;
            match shapes.iter_mut().find(|(s, _)| *s == shape) {
                Some((_, v)) => v.push(vk),
                None => shapes.push((shape, vec![vk])),
            }
        }
        suites.push(SuiteKeys { suite, leaf_key, shapes });
    }
    Ok(Package { fan_in, suites })
}

/// Writes `package` to `dir` and returns the SHA3-512 of its manifest (lowercase hex), the pin.
pub fn write_package(dir: &Path, package: &Package) -> Result<String, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut manifest = format!("fan-in {}\n", package.fan_in);
    for s in &package.suites {
        manifest.push_str(&format!("suite {} {}\n", s.suite, hex::encode(s.leaf_key)));
        for (shape, keys) in &s.shapes {
            for (depth, vk) in keys.iter().enumerate() {
                let file = format!("root_{}_{}x{}_d{depth}.bin", s.suite, shape.n_in, shape.n_out);
                let bytes = encode_vk(vk);
                manifest.push_str(&format!("{} {} {depth} {} {file}\n", shape.n_in, shape.n_out, sha3_hex(&bytes)));
                std::fs::write(dir.join(&file), &bytes).map_err(|e| format!("{file}: {e}"))?;
            }
        }
    }
    std::fs::write(dir.join(MANIFEST), &manifest).map_err(|e| format!("{MANIFEST}: {e}"))?;
    Ok(sha3_hex(manifest.as_bytes()))
}

/// Verifies `proof` bytes under the root key `vk`; the proof's public values on success.
pub fn verify_bytes(vk: &Vk, proof: &[u8]) -> Result<Vec<F>, String> {
    let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let proof = Proof::<SC>::decode_from_bytes_using_vk(&vk.inner, proof).map_err(|e| format!("root proof decode: {e}"))?;
        PqRefEngine::<SC>::new(vk.inner.params.clone()).verify(vk, &proof).map_err(|e| format!("root proof refused: {e:?}"))?;
        Ok(proof.public_values.concat())
    }));
    checked.unwrap_or_else(|_| Err("root proof refused".into()))
}

/// The root keys of one shape, with the length of its leaves' public values.
struct ShapeRootKeys<'a> {
    fan_in: usize,
    leaf_len: usize,
    keys: &'a [Vk],
}

impl RootKeys for ShapeRootKeys<'_> {
    fn fan_in(&self) -> usize {
        self.fan_in
    }

    fn max_depth(&self) -> usize {
        self.keys.len() - 1
    }

    fn leaf_len(&self) -> usize {
        self.leaf_len
    }

    fn verify(&self, depth: usize, proof: &[u8]) -> Result<Vec<F>, String> {
        verify_bytes(self.keys.get(depth).ok_or("no root key at this depth")?, proof)
    }
}

/// The root verifier of a package with the payment verifiers of its suites.
pub struct Verifier {
    fan_in: usize,
    suites: HashMap<u16, (Arc<dyn PaymentProofVerifier>, Vec<(Shape, Vec<Vk>)>)>,
}

/// The leaves of `entries`: the public values of each payment proof, rebuilt from its statement
/// (checked against the entry's digest) and context. All entries must be payments of one
/// suite and one shape.
fn leaves(
    entries: &[&EpochEntry],
    statement: &dyn Fn(usize) -> Option<Vec<u8>>,
    verifier: &dyn Fn(u16) -> Option<Arc<dyn PaymentProofVerifier>>,
) -> Result<(u16, Shape, Vec<Vec<F>>), String> {
    let mut kind: Option<(u16, Shape)> = None;
    let mut out = Vec::with_capacity(entries.len());
    for (i, e) in entries.iter().enumerate() {
        if e.kind != PAYMENT {
            return Err(format!("entry {i}: not a payment"));
        }
        let v = verifier(e.suite).ok_or_else(|| format!("entry {i}: suite {} has no root keys", e.suite))?;
        let bytes = statement(i).ok_or_else(|| format!("entry {i}: no statement"))?;
        if Sha3_512::digest(&bytes)[..] != e.statement[..] {
            return Err(format!("entry {i}: the statement is not the entry's"));
        }
        let shape = SuiteVerifier::shape_of(&bytes).map_err(|err| format!("entry {i}: {err}"))?;
        match kind {
            None => kind = Some((e.suite, shape)),
            Some(k) if k != (e.suite, shape) => return Err(format!("entry {i}: one root covers one suite and one shape")),
            Some(_) => {}
        }
        let context = decode_context(&e.context).ok_or_else(|| format!("entry {i}: context"))?;
        let values = v.public_values(&bytes, &context).map_err(|err| format!("entry {i}: {err}"))?;
        if values.is_empty() {
            return Err(format!("entry {i}: no public values"));
        }
        let values = values.into_iter().map(|x| (x < F::ORDER_U32).then(|| F::from_u32(x))).collect::<Option<Vec<F>>>();
        out.push(values.ok_or_else(|| format!("entry {i}: a public value out of range"))?);
    }
    let (suite, shape) = kind.ok_or("a root over no entries")?;
    Ok((suite, shape, out))
}

impl EpochRootVerifier for Verifier {
    /// `digest` is not read: the leaves are rebuilt from the same entries the digest is.
    fn verify(&self, _digest: &Digest64, entries: &[&EpochEntry], statement: &dyn Fn(usize) -> Option<Vec<u8>>, proof: &[u8]) -> Result<(), String> {
        let (suite, shape, leaves) = leaves(entries, statement, &|s| self.suites.get(&s).map(|(v, _)| v.clone()))?;
        let keys = self.suites[&suite].1.iter().find(|(s, _)| *s == shape).map(|(_, k)| k);
        let keys = keys.ok_or_else(|| format!("no root keys for payments {}x{}", shape.n_in, shape.n_out))?;
        let depth = tree_depth(leaves.len(), self.fan_in);
        if depth >= keys.len() {
            return Err(format!("{} payments need a root of depth {depth}, the package has keys for {} depths", leaves.len(), keys.len()));
        }
        let keys = ShapeRootKeys { fan_in: self.fan_in, leaf_len: leaves[0].len(), keys };
        verify_root(&keys, &leaves, proof).map_err(|e| format!("root: {e:?}"))
    }
}

/// The root keys in `keys` (pinned by `manifest_sha3_512`) and a verifier of their roots, with
/// the payment verifiers `suites` the leaves' public values come from. Every suite of the
/// package must be among `suites`; the leaf keys are those of the package's suites.
pub fn load(
    keys: &Path,
    manifest_sha3_512: &str,
    suites: Vec<(u16, Arc<dyn PaymentProofVerifier>)>,
) -> Result<(Vec<EpochLeafKey>, Box<dyn EpochRootVerifier>), String> {
    let package = read_package(keys, manifest_sha3_512)?;
    let mut verifiers: HashMap<u16, Arc<dyn PaymentProofVerifier>> = suites.into_iter().collect();
    let mut leaf_keys = Vec::with_capacity(package.suites.len());
    let mut covered = HashMap::new();
    for s in package.suites {
        let v = verifiers.remove(&s.suite).ok_or_else(|| format!("root keys for payment suite {}, which is not configured", s.suite))?;
        leaf_keys.push(EpochLeafKey { stake: false, suite: s.suite, key: s.leaf_key });
        covered.insert(s.suite, (v, s.shapes));
    }
    Ok((leaf_keys, Box::new(Verifier { fan_in: package.fan_in, suites: covered })))
}

/// Proves roots over payments of the suites it holds verifiers of, in a thread pool of its own.
pub struct Prover {
    tp: TreeParams,
    suites: HashMap<u16, Arc<SuiteVerifier>>,
    pool: rayon::ThreadPool,
}

impl Prover {
    /// A prover of [`TreeParams::EPOCH`] trees over payments of `suites` on `threads` threads.
    pub fn new(threads: usize, suites: Vec<(u16, Arc<SuiteVerifier>)>) -> Result<Self, String> {
        let pool = rayon::ThreadPoolBuilder::new().num_threads(threads.max(1)).thread_name(|i| format!("epoch-root-{i}")).build().map_err(|e| e.to_string())?;
        Ok(Self { tp: TreeParams::EPOCH, suites: suites.into_iter().collect(), pool })
    }
}

impl EpochRootProver for Prover {
    fn prove(&self, _digest: &Digest64, entries: &[&EpochEntry], statements: &[Vec<u8>], proofs: &[Vec<u8>]) -> Result<Vec<u8>, String> {
        if statements.len() != entries.len() || proofs.len() != entries.len() {
            return Err("one statement and one proof per entry".into());
        }
        let verifier = |s: u16| self.suites.get(&s).map(|v| Arc::new(PublicValues(v.clone())) as Arc<dyn PaymentProofVerifier>);
        let (suite, _, _) = leaves(entries, &|i| statements.get(i).cloned(), &verifier)?;
        let v = &self.suites[&suite];
        let mut vk = None;
        let mut full = Vec::with_capacity(entries.len());
        for (i, e) in entries.iter().enumerate() {
            let context = decode_context(&e.context).ok_or_else(|| format!("entry {i}: context"))?;
            let (_, key, proof) = v.full_proof(&statements[i], &proofs[i], &context).map_err(|err| format!("entry {i}: {err}"))?;
            vk.get_or_insert_with(|| key.clone());
            full.push(proof);
        }
        let vk = vk.ok_or("a root over no entries")?;
        let tp = self.tp;
        let root = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.pool.install(|| prove_tree(&tp, &vk, full))));
        root.map(|r| r.bytes()).map_err(|_| "the root prover failed".into())
    }
}

/// A suite verifier as the source of public values.
struct PublicValues(Arc<SuiteVerifier>);

impl PaymentProofVerifier for PublicValues {
    fn verify(&self, statement: &[u8], proof: &[u8], context: &z0_relation::TransportContext) -> Result<(), String> {
        self.0.verify(statement, proof, context)
    }

    fn public_values(&self, statement: &[u8], context: &z0_relation::TransportContext) -> Result<Vec<u32>, String> {
        self.0.public_values(statement, context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::OnceLock;
    use z0_relation::{output_encryption_context, PaymentOutput, PaymentStatement, TransportContext, WalletKeys};

    const CHAIN: [u8; 32] = [3; 32];
    const TAG: [u8; 32] = [4; 32];

    fn statement(n_in: usize, n_out: usize, seed: u8) -> Vec<u8> {
        static KEY: OnceLock<Vec<u8>> = OnceLock::new();
        let key = KEY.get_or_init(|| WalletKeys::generate().unwrap().recipient_key().public_key().to_vec());
        let outputs = (0..n_out)
            .map(|o| {
                let c = [seed ^ (0xC0 + o as u8); 64];
                let ctx = output_encryption_context(CHAIN, 1, TAG, o as u32, &c).unwrap();
                PaymentOutput { commitment: c, envelope: z0_crypto::seal(key, &ctx, &[7u8; 410]).unwrap() }
            })
            .collect();
        PaymentStatement {
            chain_id: CHAIN,
            protocol_version: 1,
            validation_tag: TAG,
            anchor: [seed; 64],
            input_nullifiers: (0..n_in).map(|i| [seed.wrapping_add(i as u8 + 1); 64]).collect(),
            outputs,
            native_fee: z0_ledger::z0_core::Amount::from_atomic(100_000),
            attachment: None,
        }
        .canonical_bytes()
        .unwrap()
    }

    fn context() -> TransportContext {
        TransportContext { chain_id: CHAIN, protocol_version: 1, validation_tag: TAG, anchor: [1; 64], origin_count: 5, origin_root: [6; 64], parent_height: 7 }
    }

    fn entry(suite: u16, statement: &[u8]) -> EpochEntry {
        EpochEntry { kind: PAYMENT, suite, statement: Sha3_512::digest(statement).into(), context: z0_ledger::encode_context(&context()) }
    }

    /// Public values: the statement's first bytes and the context's parent height.
    struct Fake;

    impl PaymentProofVerifier for Fake {
        fn verify(&self, _: &[u8], _: &[u8], _: &TransportContext) -> Result<(), String> {
            Ok(())
        }

        fn public_values(&self, statement: &[u8], context: &TransportContext) -> Result<Vec<u32>, String> {
            Ok(statement[..4].iter().map(|b| *b as u32).chain([context.parent_height as u32]).collect())
        }
    }

    fn verifier() -> Verifier {
        let shape = Shape::new(1, 2).unwrap();
        Verifier { fan_in: 4, suites: HashMap::from([(2, (Arc::new(Fake) as Arc<dyn PaymentProofVerifier>, vec![(shape, vec![])]))]) }
    }

    fn check(v: &Verifier, entries: &[EpochEntry], statements: &[Vec<u8>]) -> Result<(), String> {
        let refs: Vec<&EpochEntry> = entries.iter().collect();
        v.verify(&[0; 64], &refs, &|i| statements.get(i).cloned(), &[1, 2, 3])
    }

    #[test]
    fn a_root_covers_payments_of_one_suite_and_one_shape_only() {
        let v = verifier();
        let a = statement(1, 2, 1);
        let b = statement(1, 2, 2);
        let wide = statement(2, 2, 3);
        let err = |entries: &[EpochEntry], statements: &[Vec<u8>]| check(&v, entries, statements).unwrap_err();

        assert!(err(&[], &[]).contains("no entries"));
        let mut stake = entry(2, &a);
        stake.kind = 3;
        assert!(err(&[stake], std::slice::from_ref(&a)).contains("not a payment"));
        assert!(err(&[entry(3, &a)], std::slice::from_ref(&a)).contains("no root keys"));
        assert!(err(&[entry(2, &a), entry(2, &wide)], &[a.clone(), wide.clone()]).contains("one shape"));
        assert!(err(&[entry(2, &a)], std::slice::from_ref(&b)).contains("not the entry's"));
        assert!(err(&[entry(2, &a), entry(2, &b)], std::slice::from_ref(&a)).contains("no statement"));
        let mut cut = entry(2, &a);
        cut.context.pop();
        assert!(err(&[cut], std::slice::from_ref(&a)).contains("context"));
        // Everything up to the keys is in order: this package has none for the shape.
        assert!(err(&[entry(2, &a), entry(2, &b)], &[a.clone(), b.clone()]).contains("keys for 0 depths"));
    }

    #[test]
    fn the_leaves_are_the_public_values_in_entry_order() {
        let a = statement(1, 2, 1);
        let b = statement(1, 2, 2);
        let entries = [entry(2, &b), entry(2, &a)];
        let refs: Vec<&EpochEntry> = entries.iter().collect();
        let statements = [b.clone(), a.clone()];
        let fake = |_| Some(Arc::new(Fake) as Arc<dyn PaymentProofVerifier>);
        let (suite, shape, leaves) = leaves(&refs, &|i| statements.get(i).cloned(), &fake).unwrap();
        assert_eq!((suite, shape), (2, Shape::new(1, 2).unwrap()));
        let want = |s: &[u8]| Fake.public_values(s, &context()).unwrap().into_iter().map(F::from_u32).collect::<Vec<F>>();
        assert_eq!(leaves, vec![want(&b), want(&a)]);
    }

    #[test]
    fn a_verifier_without_public_values_refuses_to_be_a_leaf() {
        struct Plain;
        impl PaymentProofVerifier for Plain {
            fn verify(&self, _: &[u8], _: &[u8], _: &TransportContext) -> Result<(), String> {
                Ok(())
            }
        }
        let a = statement(1, 2, 1);
        let remembering = crate::node::Remembering::new(Arc::new(Plain));
        assert!(remembering.public_values(&a, &context()).is_err());
        let remembering = crate::node::Remembering::new(Arc::new(Fake));
        assert_eq!(remembering.public_values(&a, &context()), Fake.public_values(&a, &context()));
    }

    fn write(dir: &Path, manifest: &str, files: &[(&str, &[u8])]) -> String {
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(MANIFEST), manifest).unwrap();
        for (name, bytes) in files {
            std::fs::write(dir.join(name), bytes).unwrap();
        }
        sha3_hex(manifest.as_bytes())
    }

    #[test]
    fn a_root_key_manifest_is_read_only_in_its_one_form() {
        let dir = std::env::temp_dir().join(format!("z0-root-manifest-{}", std::process::id()));
        let leaf = "ab".repeat(64);
        let k0 = sha3_hex(b"zero");
        let k1 = sha3_hex(b"one");
        let good = format!("fan-in 4\nsuite 2 {leaf}\n1 2 0 {k0} r0.bin\n1 2 1 {k1} r1.bin\n");
        let pin = write(&dir, &good, &[("r0.bin", b"zero"), ("r1.bin", b"one")]);
        let (fan_in, suites) = read_manifest(&dir, &pin).unwrap();
        assert_eq!(fan_in, 4);
        assert_eq!(suites.len(), 1);
        assert_eq!((suites[0].0, suites[0].1), (2, [0xab; 64]));
        assert_eq!(suites[0].2.iter().map(|k| k.1).collect::<Vec<_>>(), vec![0, 1]);
        assert!(read_manifest(&dir, &sha3_hex(b"other")).unwrap_err().contains("pin"));
        // The digests match, the keys do not decode.
        assert!(read_package(&dir, &pin).is_err());
        let pin = write(&dir, &good, &[("r0.bin", b"changed"), ("r1.bin", b"one")]);
        assert!(read_package(&dir, &pin).err().unwrap().contains("differs"));

        for bad in [
            format!("suite 2 {leaf}\n1 2 0 {k0} r0.bin\n"),
            format!("fan-in 1\nsuite 2 {leaf}\n1 2 0 {k0} r0.bin\n"),
            format!("fan-in 4\n1 2 0 {k0} r0.bin\n"),
            format!("fan-in 4\nsuite 2 {leaf}\n1 2 1 {k1} r1.bin\n"),
            format!("fan-in 4\nsuite 2 {leaf}\n1 2 0 {k0} r0.bin\n1 2 0 {k1} r1.bin\n"),
            format!("fan-in 4\nsuite 2 {leaf}\n1 2 0 {k0} ../r0.bin\n"),
            format!("fan-in 4\nsuite 2 {leaf}\n1 9 0 {k0} r0.bin\n"),
            format!("fan-in 4\nsuite 2 {leaf}\nsuite 2 {leaf}\n1 2 0 {k0} r0.bin\n"),
            format!("fan-in 4\nsuite 2 {leaf}\n"),
            format!("fan-in 4\nsuite 2 ab\n1 2 0 {k0} r0.bin\n"),
        ] {
            let pin = write(&dir, &bad, &[]);
            assert!(read_manifest(&dir, &pin).is_err(), "{bad}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
