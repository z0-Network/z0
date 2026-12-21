//! The whole native verifier of one app proof as one circuit, with no stated inputs: GKR, batch
//! constraints, the stacked reduction, the WHIR algebra and the WHIR hashing for every query, all
//! bound to one Fiat-Shamir transcript. What the circuit does not do yet is bind the preamble of
//! that transcript (vk hash, commitments, public values) to public inputs.
//!
//! The run is heavy (about 80 M main cells; the CPU reference prover needs about 6 GB at rate
//! 1/4 and more than 11 GB at rate 1/8), so the tests are ignored by default and use rate 1/4:
//!   cargo test --offline --release -p z0-recursion --test verifier_circuit -- --ignored --nocapture

use openvm_stark_backend::{
    codec::Encode,
    keygen::types::MultiStarkVerifyingKey,
    p3_air::BaseAir,
    p3_field::PrimeCharacteristicRing,
    p3_matrix::{dense::RowMajorMatrix, Matrix},
    proof::Proof,
    soundness::pq::{PqEstimate, PqTarget},
    test_utils::{FibFixture, InteractionsFixture11, PreprocessedFibFixture, TestFixture},
    AirRef, MerkleLeaf, StarkEngine, SystemParams,
};
use openvm_stark_sdk::config::pq::{
    pq_app_params, pq_system_params, pq_root_params_johnson_m2_d52, pq_root_params_with_blowup,
    Pq128RootConfig, Pq128RootD52Config, PqConfig, PqRefEngine, PQ_JOHNSON_M2_D52,
};
use p3_baby_bear::BabyBear;
use z0_recursion::{
    circuit::{Circuit, Node, Options, UniformNode, VerifierCircuit, SC},
    digest::{digest_trace, leaf_digest, level_digests, node_digest, root_statement, root_values, top_digest, tree_depth, domain, LEAF_TAG, NODE_TAG},
    mixed::{verify_mixed_root, MixedError},
    preamble::{preamble_layout, preamble_trace},
    root::{verify_root, RootError, RootKeys},
    stacked::stack_traces,
    whir_final::base_points,
    whir_hash::HashBase,
};


/// Peak resident memory of this process so far, in MB (Linux).
/// CPU seconds of this process so far, all threads (Linux).
fn cpu_s() -> f64 {
    let (u, s) = cpu_user_sys();
    u + s
}

/// User and system CPU seconds of this process so far (Linux).
fn cpu_user_sys() -> (f64, f64) {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let fields: Vec<f64> = stat.rsplit_once(')').map_or("", |x| x.1).split_whitespace().map(|x| x.parse().unwrap_or(0.0)).collect();
    fields.get(11).zip(fields.get(12)).map_or((0.0, 0.0), |(u, s)| (u / 100.0, s / 100.0))
}

/// Wall, user and system seconds of the steps of one proof, printed as one line.
struct Phases {
    name: String,
    last: (std::time::Instant, (f64, f64)),
    line: String,
}

impl Phases {
    fn new(name: &str) -> Self {
        Self { name: name.to_string(), last: (std::time::Instant::now(), cpu_user_sys()), line: String::new() }
    }

    fn mark(&mut self, step: &str) {
        let now = (std::time::Instant::now(), cpu_user_sys());
        let wall = (now.0 - self.last.0).as_secs_f64();
        self.line.push_str(&format!(" {step} {wall:.1}/{:.0}/{:.0}", now.1 .0 - self.last.1 .0, now.1 .1 - self.last.1 .1));
        self.last = now;
    }

    fn print(&self) {
        eprintln!("{}: phases (wall/user/sys s):{}", self.name, self.line);
    }
}

fn peak_mb() -> u64 {
    status_mb("VmHWM:")
}

/// Starts a new peak: the next `peak_mb` is the peak since this call (Linux `clear_refs` 5).
fn reset_peak() {
    let _ = std::fs::write("/proc/self/clear_refs", "5");
}

/// Returns the heap pages that witness generation freed to the system. glibc keeps them
/// otherwise, and they would count as memory of the prover.
fn release_freed_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        extern "C" {
            fn malloc_trim(pad: usize) -> i32;
        }
        // SAFETY: `malloc_trim` only returns free heap pages to the system.
        unsafe {
            malloc_trim(0);
        }
    }
}

/// A memory line of `/proc/self/status` in MB (Linux; 0 elsewhere).
fn status_mb(key: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with(key)).and_then(|l| l.split_whitespace().nth(1).and_then(|x| x.parse::<u64>().ok())))
        .map_or(0, |kb| kb / 1024)
}

fn run<RC: PqConfig>(name: &str, params: SystemParams) {
    run_on::<RC>(name, params, &sample::<RC>(false));
}

fn run_on<RC: PqConfig>(name: &str, mut params: SystemParams, fx: &impl Circuit<RC>) {
    // The presets bound the stacked width below this circuit's and the constraint degree at 3.
    // Both are changed here, with the query numbers of the preset, and the estimator is rerun
    // on the verifying key of the circuit below. Without `shared-preprocessed` every
    // preprocessed trace is its own commitment and the total width is larger.
    params.w_stack = params.w_stack.max(if cfg!(feature = "shared-preprocessed") { 64 } else { 1024 });
    let params = z0_recursion::circuit_params(params);
    let queries: Vec<usize> = params.whir.rounds.iter().map(|r| r.num_queries).collect();
    let engine = PqRefEngine::<RC>::new(params);
    let (pk, vk) = fx.keygen(&engine);
    let est = PqEstimate::estimate_for_vk(&vk, RC::hash_spec(), PqTarget::QROM_128);
    eprintln!(
        "{name}: estimator on the circuit vk (degree {}, w_stack {}): RBR {:.1} bits, security {:.1} bits, meets the target: {}",
        vk.inner.params.max_constraint_degree,
        vk.inner.params.w_stack,
        est.rbr_bits,
        est.security_bits,
        est.meets_target()
    );
    let t = std::time::Instant::now();
    let proof = fx.prove(&engine, &pk);
    let prove_s = t.elapsed().as_secs_f64();
    let t = std::time::Instant::now();
    engine.verify(&vk, &proof).expect("the verifier circuit verifies");
    let verify_s = t.elapsed().as_secs_f64();
    let stacked: usize = proof.stacking_proof.stacking_openings.iter().map(|v| v.len()).sum();
    eprintln!(
        "{name}: queries {queries:?}, {stacked} stacked columns, {} bytes, prove {prove_s:.2} s, verify {verify_s:.3} s, process peak {} MB",
        proof.encode_to_vec().unwrap().len(),
        peak_mb()
    );
    // Where the bytes are, from element counts (4 bytes per base element, 40 per extension
    // element, the digest size of the configuration).
    let wp = &proof.whir_proof;
    let digest = core::mem::size_of_val(&proof.common_main_commit);
    let mut accounted = 0usize;
    let mut line = |what: &str, bytes: usize| {
        accounted += bytes;
        eprintln!("  {what}: {bytes} bytes");
    };
    let (mut rows_main, mut paths_main, mut rows_other, mut paths_other) = (0, 0, 0, 0);
    for (c, (rows, paths)) in wp.initial_round_opened_rows.iter().zip(&wp.initial_round_merkle_proofs).enumerate() {
        let r: usize = rows.iter().flatten().map(|row| 4 * row.len()).sum();
        let p: usize = paths.iter().map(|path| digest * path.len()).sum();
        if c == 0 {
            (rows_main, paths_main) = (r, p);
        } else {
            rows_other += r;
            paths_other += p;
        }
    }
    line("initial round, common main: opened rows", rows_main);
    line("initial round, common main: Merkle paths", paths_main);
    line(&format!("initial round, {} other commitments: opened rows", wp.initial_round_opened_rows.len() - 1), rows_other);
    line(&format!("initial round, {} other commitments: Merkle paths", wp.initial_round_opened_rows.len() - 1), paths_other);
    line("later rounds: opened values", wp.codeword_opened_values.iter().flatten().map(|v| 40 * v.len()).sum());
    line("later rounds: Merkle paths", wp.codeword_merkle_proofs.iter().flatten().map(|path| digest * path.len()).sum());
    line("final polynomial, WHIR sumchecks, out-of-domain values", 40 * (wp.final_poly.len() + 2 * wp.whir_sumcheck_polys.len() + wp.ood_values.len()));
    line("column openings", proof.batch_constraint_proof.column_openings.iter().flatten().map(|v| 40 * v.len()).sum());
    line("stacking openings", 40 * stacked);
    eprintln!("  accounted: {accounted} bytes");
}

/// The complete circuit under the tree-node profile, with its cell counts.
#[test]
#[ignore]
fn verifier_circuit_proves_and_verifies() {
    let fx = sample::<SC>(false);
    assert_eq!(fx.fw.acc, fx.whir.rounds.last().unwrap().claim_out);
    fx.describe("verifier circuit of the toy app proof");
    drop(fx);
    run::<SC>("tree node: unique, poseidon2-24, rate 1/4, H 2^20", pq_app_params(20).unwrap());
}

/// A proof whose opened cell was changed is refused: algebra and hashing see the same changed
/// cell, and the Merkle root is no longer the commitment in the transcript.
#[test]
#[ignore]
fn a_changed_opened_cell_is_refused() {
    let mut params = pq_app_params(20).unwrap();
    params.w_stack = params.w_stack.max(1024);
    let params = z0_recursion::circuit_params(params);
    let engine = PqRefEngine::<SC>::new(params);
    let fx = sample::<SC>(true);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (vk, proof) = fx.keygen_and_prove(&engine);
        engine.verify(&vk, &proof).is_ok()
    }));
    assert!(!matches!(result, Ok(true)));
}

/// Bytes and times under the root profile (SHA3-512, unique decoding) at rate 1/4.
#[test]
#[ignore]
fn verifier_circuit_root_measure() {
    run::<Pq128RootConfig>("root: unique, sha3-512, rate 1/4", pq_root_params_with_blowup(2).unwrap());
}

/// The root with its own parameters instead of a changed preset: unique decoding, SHA3-512,
/// constraint degree 7, a stacked width that fits the circuit, queries chosen for these by
/// `pq_system_params`; stacked height 2^20 at rates 1/4 and 1/8, and 2^22 at rate 1/4.
#[test]
#[ignore]
fn verifier_circuit_root_shapes_measure() {
    let w_stack = if cfg!(feature = "shared-preprocessed") { 64 } else { 1024 };
    for (log_blowup, n_stack) in [(2usize, 18usize), (3, 18), (2, 20)] {
        let params = pq_system_params(PqTarget::QROM_128, log_blowup, 2, n_stack, w_stack, z0_recursion::MAX_CONSTRAINT_DEGREE);
        run::<Pq128RootConfig>(&format!("root: unique, sha3-512, rate 1/{}, H 2^{}", 1 << log_blowup, n_stack + 2), params);
    }
}

/// Two levels. Level 1: the verifier circuit of the toy app proof, proved as a tree node
/// (Poseidon2-24, unique decoding, rate 1/4, stacked height 2^20, degree 7). Level 2: the
/// verifier circuit of that node proof (shared preprocessed commitment, public values,
/// degree-7 constraints), proved as the root (SHA3-512). This is the cost of one internal step
/// of an aggregation tree per child, and of the root over a node.
#[cfg(feature = "shared-preprocessed")]
#[test]
#[ignore]
fn node_of_a_node_measure() {
    let degree = z0_recursion::MAX_CONSTRAINT_DEGREE;
    let node_params = opts().node_params(pq_system_params(PqTarget::QROM_128, 2, 4, 16, 64, degree));
    let engine = PqRefEngine::<SC>::new(node_params.clone());
    let fx = sample::<SC>(false);
    let (pk, vk) = fx.keygen(&engine);
    let est = PqEstimate::estimate_for_vk(&vk, SC::hash_spec(), PqTarget::QROM_128);
    let t = std::time::Instant::now();
    let proof = fx.prove(&engine, &pk);
    let prove_s = t.elapsed().as_secs_f64();
    engine.verify(&vk, &proof).expect("the node proof verifies");
    eprintln!(
        "level 1, tree node: queries {:?}, {} bytes, prove {prove_s:.2} s; estimator RBR {:.1} bits, meets the target: {}",
        node_params.whir.rounds.iter().map(|r| r.num_queries).collect::<Vec<_>>(),
        proof.encode_to_vec().unwrap().len(),
        est.rbr_bits,
        est.meets_target()
    );
    drop((fx, pk, engine));
    let fx = leaf::<Pq128RootConfig>(&vk, proof, false);
    fx.describe("verifier circuit of a node proof");
    // Stacked height 2^20: at 2^22 the reference prover passes 10 GB on this circuit.
    let root_params = pq_system_params(PqTarget::QROM_128, 2, 2, 18, 128, degree);
    run_on::<Pq128RootConfig>("level 2, root over a node: unique, sha3-512, rate 1/4, H 2^20", root_params, &fx);
}

/// The engine that proves tree nodes: the reference engine, or with `cpu-engine` the optimized
/// CPU engine. Both produce the same proofs.
#[cfg(all(feature = "shared-preprocessed", not(feature = "cpu-engine")))]
type NodeEngine = PqRefEngine<SC>;
#[cfg(all(feature = "shared-preprocessed", feature = "cpu-engine"))]
type NodeEngine = openvm_stark_sdk::config::pq::PqCpuEngine<SC>;
#[cfg(feature = "shared-preprocessed")]
const NODE_ENGINE: &str = if cfg!(feature = "cpu-engine") { "cpu engine" } else { "reference engine" };

/// Proves `fx` as a tree node (Poseidon2-24) and returns its verifying key and proof.
#[cfg(feature = "shared-preprocessed")]
fn prove_node(name: &str, params: &SystemParams, fx: impl Circuit<SC>) -> (MultiStarkVerifyingKey<SC>, Proof<SC>) {
    // The peaks printed below are this step's: keygen, witness generation and proving.
    reset_peak();
    let cpu0 = cpu_s();
    let mut phases = Phases::new(name);
    let engine = NodeEngine::new(params.clone());
    let (pk, vk) = fx.keygen(&engine);
    phases.mark("keygen");
    eprintln!("{name}: key pre-hash {:?}", vk.pre_hash);
    let est = PqEstimate::estimate_for_vk(&vk, SC::hash_spec(), PqTarget::QROM_128);
    // As `Circuit::prove`, but the host copies of the key and of the traces are dropped
    // before proving, and the peak before proving is printed (witness generation and fixtures).
    use openvm_stark_backend::prover::DeviceDataTransporter;
    let device = engine.device();
    let d_pk = device.transport_pk_to_device(&pk);
    drop(pk);
    phases.mark("key to device");
    let d_ctx = {
        let ctx = fx.proving_ctx();
        phases.mark("witness");
        device.transport_proving_ctx_to_device(&ctx)
    };
    // The fixture (the children's witnesses) is not needed while proving.
    drop(fx);
    phases.mark("traces to device");
    let before_mb = peak_mb();
    release_freed_memory();
    phases.mark("release");
    eprintln!("{name}: resident before proving {} MB", status_mb("VmRSS:"));
    let cpu1 = cpu_s();
    let t = std::time::Instant::now();
    // `Z0_RSS_TRACE=1`: the resident memory every second while the node is proved.
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sampler = std::env::var("Z0_RSS_TRACE").is_ok().then(|| {
        let done = done.clone();
        std::thread::spawn(move || {
            let mut line = String::new();
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                line.push_str(&format!(" {:.0}s:{}", t.elapsed().as_secs_f64(), status_mb("VmRSS:")));
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            eprintln!("resident MB while proving:{line}");
        })
    });
    let proof = engine.prove(&d_pk, d_ctx).unwrap();
    let prove_s = t.elapsed().as_secs_f64();
    let cpu2 = cpu_s();
    phases.mark("prove");
    phases.print();
    eprintln!("{name}: cpu keygen and witness {:.0} s, prove {:.0} s", cpu1 - cpu0, cpu2 - cpu1);
    done.store(true, std::sync::atomic::Ordering::Relaxed);
    if let Some(s) = sampler {
        s.join().unwrap();
    }
    drop(d_pk);
    let t = std::time::Instant::now();
    engine.verify(&vk, &proof).expect("the node proof verifies");
    eprintln!("{name}: process peak before proving {before_mb} MB");
    eprintln!(
        "{name}: {NODE_ENGINE}, {} AIRs, queries {:?}, {} stacked columns, {} bytes, prove {prove_s:.2} s, verify {:.3} s, process peak {} MB; estimator RBR {:.1} bits, meets the target: {}",
        vk.inner.per_air.len(),
        params.whir.rounds.iter().map(|r| r.num_queries).collect::<Vec<_>>(),
        proof.stacking_proof.stacking_openings.iter().map(|v| v.len()).sum::<usize>(),
        proof.encode_to_vec().unwrap().len(),
        t.elapsed().as_secs_f64(),
        peak_mb(),
        est.rbr_bits,
        est.meets_target()
    );
    assert!(est.meets_target());
    (vk, proof)
}

/// Node parameters: `pq_system_params` at rate 1/4 with `l_skip` 4 and degree 7, with the coset
/// size `2^k_whir` of the WHIR queries as a parameter (the preset value is 4). The query numbers
/// follow from the target as in `pq_system_params`; the estimator runs on every verifying key.
/// `Z0_NODE_LOG_BLOWUP` (default 2) and `Z0_NODE_LIST_M` (default 0, unique decoding) set the
/// rate and the WHIR regime of the nodes.
#[cfg(feature = "shared-preprocessed")]
fn node_params(log_height: usize, w_stack: usize, k_whir: usize) -> SystemParams {
    let log_blowup = env_usize("Z0_NODE_LOG_BLOWUP", 2);
    let list_m = env_usize("Z0_NODE_LIST_M", 0);
    outer_params(log_height, w_stack, k_whir, log_blowup, list_m)
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|x| x.parse().ok()).unwrap_or(default)
}

fn env_flag(name: &str, default: bool) -> bool {
    env_usize(name, default as usize) != 0
}

/// The reductions, each on unless its switch is 0 (`Z0_PV_DIGEST`, `Z0_LANE_HORNER`,
/// `Z0_FUSE`, `Z0_SPLIT_TRANSCRIPT`, `Z0_UNION_WALK`); node and root proofs with the ZK layer if
/// `Z0_ZK_NODES=1`.
fn opts() -> Options {
    Options {
        digest: env_flag("Z0_PV_DIGEST", true),
        lanes: env_flag("Z0_LANE_HORNER", true),
        fuse: env_flag("Z0_FUSE", true),
        split_transcript: env_flag("Z0_SPLIT_TRANSCRIPT", true),
        zk_nodes: env_flag("Z0_ZK_NODES", false),
        union: env_flag("Z0_UNION_WALK", true),
    }
}

/// The circuit of `proof`; `tamper`: one opened cell changed after the native verification, so
/// every component sees the same changed proof and only the Merkle root differs.
fn leaf<RC: PqConfig>(vk: &MultiStarkVerifyingKey<SC>, proof: Proof<SC>, tamper: bool) -> VerifierCircuit<RC> {
    let change = |proof: &mut Proof<SC>, _: &mut [BabyBear]| {
        if tamper {
            proof.whir_proof.initial_round_opened_rows[0][5][3][0] += BabyBear::ONE;
        }
    };
    VerifierCircuit::build(vk, proof, Some(&change), true, HashBase::default(), &opts())
}

/// The circuit of a proof of the interactions fixture.
fn sample<RC: PqConfig>(tamper: bool) -> VerifierCircuit<RC> {
    let params = z0_recursion::inner_params(pq_app_params(16).unwrap());
    let engine = PqRefEngine::<SC>::new(params.clone());
    let (vk, proof): (MultiStarkVerifyingKey<SC>, Proof<SC>) = InteractionsFixture11.keygen_and_prove(&engine);
    leaf(&vk, proof, tamper)
}

/// Parameters of a node or root proof: rate `2^-log_blowup`, list decoding at multiplicity
/// `list_m` in every WHIR round (0: unique decoding), final polynomial `Z0_LOG_FINAL` (default
/// the preset maximum), query numbers from the M-QROM 128 target. Coset leaves, unless
/// `Z0_ROW_LEAVES=1` (the launch hashing).
#[cfg(feature = "shared-preprocessed")]
fn outer_params(log_height: usize, w_stack: usize, k_whir: usize, log_blowup: usize, list_m: usize) -> SystemParams {
    use openvm_stark_sdk::config::pq::PQ_WHIR_MAX_LOG_FINAL_POLY_LEN;
    let l_skip = env_usize("Z0_L_SKIP", 4);
    let p = pq_system_params(PqTarget::QROM_128, 2, l_skip, log_height - l_skip, w_stack, z0_recursion::MAX_CONSTRAINT_DEGREE);
    let proximity = match list_m {
        0 => openvm_stark_backend::WhirProximityStrategy::UniqueDecoding,
        m => openvm_stark_backend::WhirProximityStrategy::ListDecoding { m },
    };
    let p = SystemParams::new(
        log_blowup,
        l_skip,
        log_height - l_skip,
        w_stack,
        env_usize("Z0_LOG_FINAL", PQ_WHIR_MAX_LOG_FINAL_POLY_LEN),
        0,
        0,
        proximity,
        PqTarget::QROM_128.required_rbr_bits().ceil() as usize,
        p.logup,
        z0_recursion::MAX_CONSTRAINT_DEGREE,
        0,
        k_whir,
    )
    .with_leaf(if env_usize("Z0_ROW_LEAVES", 0) == 1 { MerkleLeaf::Row } else { MerkleLeaf::Coset });
    opts().node_params(p)
}

/// A 2-to-1 aggregation tree over the verifier of the toy proof. Leaf node: the verifier circuit
/// of the toy proof. Internal node: the verifier circuits of two node proofs side by side. The
/// internal node over two internal nodes is the step that repeats up the tree. All nodes are
/// proved with Poseidon2-24 at rate 1/4 and the estimator runs on every verifying key. The two
/// children of a node are the same proof here; the circuit and its cost do not depend on that.
/// `Z0_NODE_LEVELS` (default 2) is the number of internal levels proved, `Z0_NODE_LOG_HEIGHT`
/// (default 20) the log of the stacked height of the internal nodes, `Z0_K_WHIR` the log of the
/// coset size of all nodes.
#[cfg(feature = "shared-preprocessed")]
#[test]
#[ignore]
fn two_to_one_node_measure() {
    let levels: usize = std::env::var("Z0_NODE_LEVELS").ok().and_then(|x| x.parse().ok()).unwrap_or(2);
    let log_height: usize = std::env::var("Z0_NODE_LOG_HEIGHT").ok().and_then(|x| x.parse().ok()).unwrap_or(20);
    let k_whir: usize = std::env::var("Z0_K_WHIR").ok().and_then(|x| x.parse().ok()).unwrap_or(openvm_stark_sdk::config::pq::PQ_K_WHIR);
    let leaf_params = node_params(20, 64, k_whir);
    let (mut params, (mut vk, mut proof)) = {
        let fx = sample::<SC>(false);
        (leaf_params.clone(), prove_node("leaf node (verifier of the toy proof)", &leaf_params, fx))
    };
    for level in 1..=levels {
        let node = Node::<SC>::new(vec![(&vk, proof.clone()), (&vk, proof.clone())], &opts());
        let cells = node.describe(&format!("internal node, level {level}"));
        // Stacked height 2^20 (or 2^`Z0_NODE_LOG_HEIGHT`); the width bound follows the circuit.
        let w_stack = (cells >> log_height).next_power_of_two().max(64) * 2;
        params = node_params(log_height, w_stack, k_whir);
        (vk, proof) = prove_node(&format!("internal node, level {level} (2 children, {cells} cells)"), &params, node);
    }
    root_wrap(&params, &vk, proof, 1 << levels);
}

/// The experimental Johnson m = 2 / 52-byte profile at rate 1/4, if the preset reaches the target
/// there.
#[test]
#[ignore]
fn verifier_circuit_root_johnson_measure() {
    match pq_root_params_johnson_m2_d52(2) {
        Ok(params) => run::<Pq128RootD52Config>(&format!("root: {PQ_JOHNSON_M2_D52}, rate 1/4"), params),
        Err(_) => eprintln!("root: {PQ_JOHNSON_M2_D52}: no rate 1/4 preset at the target"),
    }
}

/// The leaf node over a real payment proof (payment-air, branch `m5-leaf`, example `m5_leaf`:
/// a d2 payment with note version 3 at the mainnet maturity, proved with the pq128 app preset
/// and this build's proof format, without the ZK layer). `Z0_PAYMENT_LEAF` is the directory
/// with `vk.postcard`, `proof.bin` and `log_height`. `Z0_NODE_LEVELS` (default 0) internal levels
/// are proved above it as in [`two_to_one_node_measure`].
#[cfg(feature = "shared-preprocessed")]
#[test]
#[ignore]
fn payment_leaf_measure() {
    let Ok(dir) = std::env::var("Z0_PAYMENT_LEAF") else {
        eprintln!("Z0_PAYMENT_LEAF not set: skipped");
        return;
    };
    let (vk, proof) = leaf_input(&std::path::PathBuf::from(dir));
    let levels = env_usize("Z0_NODE_LEVELS", 0);
    let log_height = env_usize("Z0_NODE_LOG_HEIGHT", 20);
    let k_whir = env_usize("Z0_K_WHIR", 3);
    let fan_in = env_usize("Z0_LEAF_FANIN", 1);
    // The inner parameters are the ones in the payment key (the launch preset for a launch key).
    let app_params = vk.inner.params.clone();
    eprintln!(
        "payment proof: {} AIRs, {} bytes, rate 1/{}, {:?}, queries {:?}",
        vk.inner.per_air.len(),
        proof.encode_to_vec().unwrap().len(),
        1 << app_params.log_blowup,
        app_params.whir.proximity,
        app_params.whir.rounds.iter().map(|r| r.num_queries).collect::<Vec<_>>()
    );
    let (mut params, (mut vk, mut proof)) = if fan_in == 1 {
        let fx = leaf::<SC>(&vk, proof, false);
        let cells = fx.describe("payment leaf");
        if env_usize("Z0_LEAF_PROVE", 1) == 0 {
            return;
        }
        let params = node_params(log_height, (cells >> log_height).next_power_of_two().max(64) * 2, k_whir);
        if env_usize("Z0_DEBUG", 0) == 1 {
            let engine = PqRefEngine::<SC>::new(params.clone());
            engine.debug(&fx.airs(), &fx.proving_ctx());
            return;
        }
        let out = prove_node(&format!("payment leaf ({cells} cells)"), &params, fx);
        (params, out)
    } else {
        let node = Node::<SC>::new((0..fan_in).map(|_| (&vk, proof.clone())).collect(), &opts());
        let cells = node.describe(&format!("payment leaf of {fan_in}"));
        if env_usize("Z0_LEAF_PROVE", 1) == 0 {
            return;
        }
        let params = node_params(log_height, (cells >> log_height).next_power_of_two().max(64) * 2, k_whir);
        let out = prove_node(&format!("payment leaf of {fan_in} ({cells} cells)"), &params, node);
        (params, out)
    };
    for level in 1..=levels {
        let node = Node::<SC>::new(vec![(&vk, proof.clone()), (&vk, proof.clone())], &opts());
        let cells = node.describe(&format!("payment node, level {level}"));
        let w_stack = (cells >> log_height).next_power_of_two().max(64) * 2;
        params = node_params(log_height, w_stack, k_whir);
        (vk, proof) = prove_node(&format!("payment node, level {level} (2 children, {cells} cells)"), &params, node);
    }
    root_wrap(&params, &vk, proof, 1 << levels);
}

/// The verifying key and proof of a leaf input directory, the proof decoded with the key's
/// Keccak links.
fn leaf_input(dir: &std::path::Path) -> (MultiStarkVerifyingKey<SC>, Proof<SC>) {
    let vk: MultiStarkVerifyingKey<SC> = postcard::from_bytes(&std::fs::read(dir.join("vk.postcard")).unwrap()).expect("payment verifying key");
    let bytes = std::fs::read(dir.join("proof.bin")).unwrap();
    let mut reader = &bytes[..];
    let proof = Proof::<SC>::decode_with_links(&mut reader, Some(&vk.inner)).expect("payment proof");
    assert!(reader.is_empty(), "trailing bytes after the payment proof");
    (vk, proof)
}

/// The block root: one node over the last proof, at the rate and regime of `Z0_ROOT_LOG_BLOWUP`
/// and `Z0_ROOT_LIST_M` (no wrap when `Z0_ROOT_LOG_BLOWUP` is unset), stacked height
/// `Z0_ROOT_LOG_HEIGHT` (default 20), coset `Z0_ROOT_K_WHIR` (default 3). The root proof is
/// checked from its bytes and a flipped byte is refused.
#[cfg(feature = "shared-preprocessed")]
/// The root over the top proof of a tree of `count` payments: its parameters, key and proof.
fn prove_root(_params: &SystemParams, vk: &MultiStarkVerifyingKey<SC>, proof: Proof<SC>, count: usize, log_blowup: usize) -> (SystemParams, MultiStarkVerifyingKey<SC>, Proof<SC>, String) {
    let list_m = env_usize("Z0_ROOT_LIST_M", 0);
    let log_height = env_usize("Z0_ROOT_LOG_HEIGHT", 20);
    let k_whir = env_usize("Z0_ROOT_K_WHIR", 3);
    let fx = leaf::<SC>(vk, proof, false).as_root(count);
    let cells = fx.describe("root");
    let root_params = outer_params(log_height, (cells >> log_height).next_power_of_two().max(64) * 2, k_whir, log_blowup, list_m);
    let name = format!("root, rate 1/{}, list m {list_m}, H 2^{log_height}, k {k_whir} ({cells} cells)", 1 << log_blowup);
    let (root_vk, root_proof) = prove_node(&name, &root_params, fx);
    (root_params, root_vk, root_proof, name)
}

#[cfg(feature = "shared-preprocessed")]
fn root_wrap(params: &SystemParams, vk: &MultiStarkVerifyingKey<SC>, proof: Proof<SC>, count: usize) {
    use openvm_stark_backend::codec::Decode;
    let Some(log_blowup) = std::env::var("Z0_ROOT_LOG_BLOWUP").ok().and_then(|x| x.parse().ok()) else {
        return;
    };
    let inner_public = proof.public_values.concat();
    let digest = env_flag("Z0_PV_DIGEST", true) && !inner_public.is_empty();
    let (root_params, root_vk, root_proof, name) = prove_root(params, vk, proof, count, log_blowup);
    let bytes = root_proof.encode_to_vec().unwrap();
    let engine = PqRefEngine::<SC>::new(root_params);
    let t = std::time::Instant::now();
    let decoded = Proof::<SC>::decode_from_bytes(&bytes).expect("root proof decodes");
    engine.verify(&root_vk, &decoded).expect("root proof verifies from its bytes");
    let verify_s = t.elapsed().as_secs_f64();
    if digest {
        assert_eq!(decoded.public_values.concat(), root_values(count, &inner_public), "root digest");
        eprintln!("root: public values are the digest the native side computes ({} elements)", decoded.public_values.concat().len());
    }
    let mut refused = 0;
    for pos in [bytes.len() / 3, bytes.len() / 2, bytes.len() - 100] {
        let mut b = bytes.clone();
        b[pos] ^= 1;
        let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            Proof::<SC>::decode_from_bytes(&b).map(|p| engine.verify(&root_vk, &p).is_ok()).unwrap_or(false)
        }));
        if !matches!(ok, Ok(true)) {
            refused += 1;
        }
    }
    eprintln!("{name}: {} bytes, verify from bytes {verify_s:.3} s (reference engine), flipped bytes refused {refused}/3", bytes.len());
    assert_eq!(refused, 3);
}

/// Query numbers and estimator bits of the outer parameter candidates (no proving): rate 1/4 to
/// 1/64, unique decoding and list decoding at multiplicity 2, 4, 8, stacked height 2^20, coset
/// 2^3, a node-sized circuit (256 stacked columns), recursion-family workload.
#[cfg(feature = "shared-preprocessed")]
#[test]
#[ignore]
fn outer_param_table() {
    use openvm_stark_backend::soundness::pq::PqWorkload;
    use openvm_stark_sdk::config::pq::estimate;
    for log_blowup in 2..=6 {
        for m in [0, 2, 4, 8] {
            let p = outer_params(20, 256, 3, log_blowup, m);
            let e = estimate::<SC>(&p, PqWorkload::recursion_family(&p), PqTarget::QROM_128);
            println!(
                "rate 1/{:<2} m {m}: queries {:?}, final 2^{}, whir {:.1} rbr {:.1} security {:.2} meets {}",
                1 << log_blowup,
                p.whir.rounds.iter().map(|r| r.num_queries).collect::<Vec<_>>(),
                env_usize("Z0_LOG_FINAL", 10),
                e.whir_bits,
                e.rbr_bits,
                e.security_bits,
                e.meets_target()
            );
        }
    }
}

/// Query numbers of the wallet-side candidates at the launch shape (folding 2, final 2^10,
/// stacked height 2^20, list decoding m = 4): rate 1/2, 1/4 (launch), 1/8, app-family workload.
#[cfg(feature = "shared-preprocessed")]
#[test]
#[ignore]
fn inner_param_table() {
    use openvm_stark_backend::soundness::pq::PqWorkload;
    use openvm_stark_sdk::config::pq::estimate;
    for log_blowup in 1..=3 {
        for m in [0, 4] {
            let mut p = outer_params(20, 2048, 2, log_blowup, m);
            p.max_constraint_degree = 3;
            let e = estimate::<SC>(&p, PqWorkload::app_family(&p), PqTarget::QROM_128);
            let q: Vec<usize> = p.whir.rounds.iter().map(|r| r.num_queries).collect();
            println!(
                "inner rate 1/{} m {m}: queries {:?} (sum {}), rbr {:.1} security {:.2} meets {}",
                1 << log_blowup,
                q,
                q.iter().sum::<usize>(),
                e.rbr_bits,
                e.security_bits,
                e.meets_target()
            );
        }
    }
}

/// Fibonacci proofs of one verifying key with different public values `(a, b, f_n)`.
fn fib_proofs(k: usize) -> (SystemParams, MultiStarkVerifyingKey<SC>, Vec<Proof<SC>>) {
    let params = z0_recursion::inner_params(pq_app_params(16).unwrap());
    let engine = PqRefEngine::<SC>::new(params.clone());
    let mut out: Vec<(MultiStarkVerifyingKey<SC>, Proof<SC>)> = (0..k).map(|i| FibFixture::new(i as u64 + 1, 2 * i as u64 + 1, 1 << 8).keygen_and_prove(&engine)).collect();
    for (vk, _) in &out[1..] {
        assert_eq!(vk.pre_hash, out[0].0.pre_hash);
    }
    let vk = out[0].0.clone();
    (params, vk, out.drain(..).map(|(_, p)| p).collect())
}

fn native_ok(params: &SystemParams, vk: &MultiStarkVerifyingKey<SC>, proof: &Proof<SC>) -> bool {
    PqRefEngine::<SC>::new(params.clone()).verify(vk, proof).is_ok()
}

/// Proves `fx` as a node and verifies the proof; `false` if either step fails. `change` alters
/// the node proof before it is verified.
fn circuit_ok<F: Circuit<SC>>(fx: &F, change: impl FnOnce(&mut Proof<SC>)) -> bool {
    let mut params = pq_app_params(20).unwrap();
    params.w_stack = params.w_stack.max(if cfg!(feature = "shared-preprocessed") { 64 } else { 1024 });
    let engine = PqRefEngine::<SC>::new(z0_recursion::circuit_params(params));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let (vk, mut proof) = fx.keygen_and_prove(&engine);
        change(&mut proof);
        engine.verify(&vk, &proof).is_ok()
    }));
    matches!(result, Ok(true))
}

/// A node over two proofs of one shape: it verifies, its public values are the children's in
/// order, and it agrees with the native verifier on swapped statements, a changed proof and a
/// proof presented under another verifying key.
#[test]
#[ignore]
fn uniform_node_agrees_with_the_native_verifier() {
    let (params, vk, proofs) = fib_proofs(2);
    let child = |i: usize, tamper: bool| leaf::<SC>(&vk, proofs[i].clone(), tamper);
    let public: Vec<Vec<BabyBear>> = proofs.iter().map(|p| p.public_values.concat()).collect();
    assert_ne!(public[0], public[1]);

    // Honest: both verifiers accept, and the node's public values are the digest of the
    // children's, in order, as the native side computes it.
    assert!(proofs.iter().all(|p| native_ok(&params, &vk, p)));
    let node = UniformNode::of(vec![child(0, false), child(1, false)]);
    assert!(node.children[0].digest_on());
    node.describe("uniform node of two fibonacci proofs");
    let n = node.airs().len();
    let digest = |a: &[BabyBear], b: &[BabyBear]| node_digest(&[a, b].concat()).to_vec();
    assert!(circuit_ok(&node, |proof| assert_eq!(proof.public_values[n - 1], digest(&public[0], &public[1]))));

    // Swapped statements: refused by both.
    let mut swapped = proofs[0].clone();
    swapped.public_values = proofs[1].public_values.clone();
    assert!(!native_ok(&params, &vk, &swapped));
    assert!(!circuit_ok(&node, |proof| proof.public_values[n - 1] = digest(&public[1], &public[0])));

    // A changed opened cell in the second child: refused by both.
    let mut changed = proofs[1].clone();
    changed.whir_proof.initial_round_opened_rows[0][5][3][0] += BabyBear::ONE;
    assert!(!native_ok(&params, &vk, &changed));
    assert!(!circuit_ok(&UniformNode::of(vec![child(0, false), child(1, true)]), |_| {}));

    // Another leaf key: the node pins a verifying key whose pre-hash differs; refused by both.
    let mut other = vk.clone();
    other.pre_hash = [BabyBear::ONE; 16].into();
    assert!(!native_ok(&params, &other, &proofs[0]));
    let mut pinned = vec![child(0, false), child(1, false)];
    let heights: Vec<Option<usize>> = proofs[0].trace_vdata.iter().map(|v| v.as_ref().map(|v| v.log_height)).collect();
    let layout = preamble_layout(&other, &heights);
    for c in &mut pinned {
        c.pre = layout.clone();
    }
    assert!(!circuit_ok(&UniformNode::of(pinned), |_| {}));
}

/// The native tree: a level is padded with its last entry, the levels follow the count, and the
/// root binds the count, so lists that differ in length, order or any value have different roots,
/// also when padding makes their tops equal.
#[test]
fn tree_digest_pads_with_the_last_entry() {
    let leaf = |i: u32| vec![BabyBear::from_u32(i), BabyBear::from_u32(100 + i), BabyBear::from_u32(7)];
    let leaves: Vec<Vec<BabyBear>> = (0..5).map(leaf).collect();
    let digests: Vec<Vec<BabyBear>> = leaves.iter().map(|v| leaf_digest(v).to_vec()).collect();
    let level = level_digests(&digests, 4);
    assert_eq!(level.len(), 2);
    assert_eq!(level[1], node_digest(&vec![digests[4].clone(); 4].concat()).to_vec());
    let mut padded = digests.clone();
    padded.resize(8, digests[4].clone());
    let top = level_digests(&level_digests(&padded, 4), 4);
    assert_eq!(top_digest(&leaves, 4), top[0]);
    assert_eq!(root_statement(&leaves, 4), root_values(5, &top[0]));
    assert_eq!(root_statement(&leaves, 4).len(), 17);
    assert_eq!((tree_depth(1, 4), tree_depth(4, 4), tree_depth(5, 4), tree_depth(16, 4), tree_depth(17, 4)), (0, 1, 2, 2, 3));
    // Tags: a leaf digest, a node digest and a root differ on the same input.
    assert_ne!(leaf_digest(&digests[0]), node_digest(&digests[0]));
    // Another count, another order or another last entry: another root.
    let mut eight = leaves.clone();
    eight.resize(8, leaf(4));
    assert_eq!(top_digest(&eight, 4), top_digest(&leaves, 4), "padding repeats the last entry");
    assert_ne!(root_statement(&eight, 4), root_statement(&leaves, 4), "the count is bound");
    assert_ne!(root_statement(&leaves[..4], 4), root_statement(&leaves, 4));
    let mut swapped = leaves.clone();
    swapped.swap(0, 1);
    assert_ne!(root_statement(&swapped, 4), root_statement(&leaves, 4));
    let mut other = leaves.clone();
    other[4][2] += BabyBear::ONE;
    assert_ne!(root_statement(&other, 4), root_statement(&leaves, 4));
}

/// Root keys of a test chain: per depth, the root parameters and verifying key.
struct TestRootKeys {
    fan_in: usize,
    leaf_len: usize,
    keys: Vec<Option<(SystemParams, MultiStarkVerifyingKey<SC>)>>,
}

impl RootKeys for TestRootKeys {
    fn fan_in(&self) -> usize {
        self.fan_in
    }

    fn max_depth(&self) -> usize {
        self.keys.len() - 1
    }

    fn leaf_len(&self) -> usize {
        self.leaf_len
    }

    fn verify(&self, depth: usize, proof: &[u8]) -> Result<Vec<BabyBear>, String> {
        use openvm_stark_backend::codec::Decode;
        let (params, vk) = self.keys[depth].as_ref().ok_or("no root key at this depth")?;
        let proof = Proof::<SC>::decode_from_bytes(proof).map_err(|e| format!("{e:?}"))?;
        let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| PqRefEngine::<SC>::new(params.clone()).verify(vk, &proof).is_ok()));
        if !matches!(ok, Ok(true)) {
            return Err("root proof refused".into());
        }
        Ok(proof.public_values.concat())
    }
}

/// The native root verifier against real trees: leaf circuits over Fibonacci proofs, nodes of
/// fan-in 2, roots of depth 1 (two payments) and 2 (three, the last padded). Both roots verify
/// for their payments; another order, a missing entry, an extra entry, another statement, the
/// key of another depth and the root of another block are refused.
#[cfg(feature = "shared-preprocessed")]
#[test]
#[ignore]
fn root_verifier_agrees_with_the_proofs() {
    let (_, vk, proofs) = fib_proofs(4);
    let public: Vec<Vec<BabyBear>> = proofs.iter().map(|p| p.public_values.concat()).collect();
    let log_height = env_usize("Z0_NODE_LOG_HEIGHT", 22);
    let sized = |cells: usize| node_params(log_height, (cells >> log_height).next_power_of_two().max(64) * 2, 3);
    let leaf = |i: usize| {
        let fx = leaf::<SC>(&vk, proofs[i].clone(), false);
        let name = format!("leaf circuit, payment {i}");
        let p = sized(fx.describe(&name));
        let (k, proof) = prove_node(&name, &p, fx);
        assert_eq!(proof.public_values.concat(), leaf_digest(&public[i]).to_vec());
        (p, k, proof)
    };
    let leaves: Vec<_> = (0..3).map(leaf).collect();
    let node = |a: &Proof<SC>, b: &Proof<SC>, _: &SystemParams, k: &MultiStarkVerifyingKey<SC>, name: &str| {
        let fx = UniformNode::<SC>::new(vec![(k, a.clone()), (k, b.clone())], &opts());
        let np = sized(fx.describe(name));
        let (nk, proof) = prove_node(name, &np, fx);
        (np, nk, proof)
    };
    let (lp, lk) = (&leaves[0].0, &leaves[0].1);
    let n01 = node(&leaves[0].2, &leaves[1].2, lp, lk, "level 1, payments 0 and 1");
    let n22 = node(&leaves[2].2, &leaves[2].2, lp, lk, "level 1, payment 2 twice");
    let top = node(&n01.2, &n22.2, &n01.0, &n01.1, "level 2");
    let blowup = env_usize("Z0_ROOT_LOG_BLOWUP", 4);
    let (p1, k1, r1, _) = prove_root(&n01.0, &n01.1, n01.2.clone(), 2, blowup);
    let (p2, k2, r2, _) = prove_root(&top.0, &top.1, top.2.clone(), 3, blowup);
    let (b1, b2) = (r1.encode_to_vec().unwrap(), r2.encode_to_vec().unwrap());
    let leaf_len = public[0].len();
    let keys = TestRootKeys { fan_in: 2, leaf_len, keys: vec![None, Some((p1.clone(), k1.clone())), Some((p2, k2))] };

    let three = public[..3].to_vec();
    assert_eq!(verify_root(&keys, &three, &b2), Ok(()));
    assert_eq!(verify_root(&keys, &public[..2], &b1), Ok(()));

    let mut order = three.clone();
    order.swap(0, 1);
    assert_eq!(verify_root(&keys, &order, &b2), Err(RootError::Statement), "another order");
    assert!(matches!(verify_root(&keys, &three[..2], &b2), Err(RootError::Proof(_))), "a missing entry");
    let mut first_missing = three.clone();
    first_missing.remove(0);
    assert!(matches!(verify_root(&keys, &first_missing, &b2), Err(RootError::Proof(_))), "the first entry missing");
    let mut extra = three.clone();
    extra.push(three[2].clone());
    assert_eq!(verify_root(&keys, &extra, &b2), Err(RootError::Statement), "an extra entry, the last repeated");
    let mut extra_other = three.clone();
    extra_other.push(public[3].clone());
    assert_eq!(verify_root(&keys, &extra_other, &b2), Err(RootError::Statement), "an extra entry");
    let mut other = three.clone();
    other[2] = public[3].clone();
    assert_eq!(verify_root(&keys, &other, &b2), Err(RootError::Statement), "another statement");
    let mut swapped = three.clone();
    swapped[1] = public[0].clone();
    assert_eq!(verify_root(&keys, &swapped, &b2), Err(RootError::Statement), "a statement twice");
    let mut longer = three.clone();
    longer[2].push(BabyBear::ZERO);
    assert_eq!(verify_root(&keys, &longer, &b2), Err(RootError::LeafLength { index: 2, len: leaf_len + 1 }), "a leaf with one more value");
    let mut shorter = three.clone();
    shorter[0].pop();
    assert_eq!(verify_root(&keys, &shorter, &b2), Err(RootError::LeafLength { index: 0, len: leaf_len - 1 }), "a leaf with one value fewer");
    let wrong = TestRootKeys { fan_in: 2, leaf_len, keys: vec![None, Some((p1.clone(), k1.clone())), Some((p1, k1))] };
    assert!(matches!(verify_root(&wrong, &three, &b2), Err(RootError::Proof(_))), "the key of another depth");
    assert!(matches!(verify_root(&keys, &three, &b1), Err(RootError::Proof(_))), "the root of another block");
    let five = [three.clone(), three.clone()].concat()[..5].to_vec();
    assert_eq!(verify_root(&keys, &five, &b2), Err(RootError::TooDeep { depth: 3, max: 2 }));
    assert_eq!(verify_root::<_, Vec<BabyBear>>(&keys, &[], &b2), Err(RootError::Empty));
}

/// A block whose count the fan-in does not divide: the last node of a level verifies the last
/// proof of that level again, and the tree's public values are the digest the native side
/// computes with the same padding.
#[cfg(feature = "shared-preprocessed")]
#[test]
#[ignore]
fn uneven_tree_pads_with_the_last_proof() {
    let (_, vk, proofs) = fib_proofs(3);
    let public: Vec<Vec<BabyBear>> = proofs.iter().map(|p| p.public_values.concat()).collect();
    let log_height = env_usize("Z0_NODE_LOG_HEIGHT", 22);
    let node = |children: Vec<(&MultiStarkVerifyingKey<SC>, Proof<SC>)>, name: &str| {
        let fx = UniformNode::<SC>::new(children, &opts());
        let cells = fx.describe(name);
        let params = node_params(log_height, (cells >> log_height).next_power_of_two().max(64) * 2, 3);
        let (vk, proof) = prove_node(name, &params, fx);
        (params, vk, proof)
    };
    let (_, va, a) = node(vec![(&vk, proofs[0].clone()), (&vk, proofs[1].clone())], "level 1, proofs 0 and 1");
    let (_, vb, b) = node(vec![(&vk, proofs[2].clone()), (&vk, proofs[2].clone())], "level 1, proof 2 twice");
    assert_eq!(va.pre_hash, vb.pre_hash, "one key for every node of a level");
    let level1 = level_digests(&public, 2);
    assert_eq!(a.public_values.concat(), level1[0]);
    assert_eq!(b.public_values.concat(), level1[1]);
    let (_, _, top) = node(vec![(&va, a), (&va, b)], "level 2");
    assert_eq!(top.public_values.concat(), level_digests(&level1, 2)[0]);
}

/// A tree over two shapes (Fibonacci proofs of two AIRs) through `tree`: a subtree per shape at
/// depth 1 (the second shape's single proof lifted by a node over copies), a joining node, the
/// root. The root key equals the one `mixed_root_keys` builds from the dummies alone, and the
/// native verifier accepts the proofs' statements in block order and refuses another order
/// within a shape, another statement, an entry under the wrong shape and a missing entry.
#[cfg(feature = "shared-preprocessed")]
#[test]
#[ignore]
fn mixed_tree_agrees_with_the_native_statement() {
    use z0_recursion::tree::{mixed_root_keys, prove_mixed_tree, NativeMixedKeys, Shape, TreeParams};
    let (params, vk_a, a) = fib_proofs(3);
    let engine = PqRefEngine::<SC>::new(params);
    let (vk_b, b) = PreprocessedFibFixture::new(3, 5, vec![true, false, true, true, false, true, true, true]).keygen_and_prove(&engine);
    assert_ne!(vk_a.pre_hash, vk_b.pre_hash, "two shapes");
    let pa: Vec<Vec<BabyBear>> = a.iter().map(|p| p.public_values.concat()).collect();
    let pb = b.public_values.concat();
    let tp = TreeParams { fan_in: 2, ..TreeParams::EPOCH };
    let shapes = [Shape { vk: &vk_a, dummy: &a[2] }, Shape { vk: &vk_b, dummy: &b }];
    let root = prove_mixed_tree::<NodeEngine>(&tp, &shapes, vec![(0, a[0].clone()), (1, b.clone()), (0, a[1].clone())]);
    assert_eq!((root.depth, root.count), (1, 3));
    let keys = mixed_root_keys::<NodeEngine>(&tp, &shapes, 1);
    assert_eq!(keys[1].1.pre_hash, root.root.vk.pre_hash, "one root key per depth");
    let keys = NativeMixedKeys { fan_in: 2, leaf_lens: vec![pa[0].len(), pb.len()], dummies: vec![pa[2].clone(), pb.clone()], keys };
    let bytes = root.root.bytes();

    let leaves = vec![(0, pa[0].clone()), (1, pb.clone()), (0, pa[1].clone())];
    assert_eq!(verify_mixed_root(&keys, &leaves, &bytes), Ok(()));
    let shape_order = vec![(1, pb.clone()), (0, pa[0].clone()), (0, pa[1].clone())];
    assert_eq!(verify_mixed_root(&keys, &shape_order, &bytes), Ok(()), "only the order within a shape counts");
    let swapped = vec![(0, pa[1].clone()), (1, pb.clone()), (0, pa[0].clone())];
    assert_eq!(verify_mixed_root(&keys, &swapped, &bytes), Err(MixedError::Statement), "another order within a shape");
    let wrong_shape = vec![(0, pa[0].clone()), (0, pb.clone()), (1, pa[1].clone())];
    assert!(verify_mixed_root(&keys, &wrong_shape, &bytes).is_err(), "entries under the wrong shape");
    let mut other = leaves.clone();
    other[1].1[2] += BabyBear::ONE;
    assert_eq!(verify_mixed_root(&keys, &other, &bytes), Err(MixedError::Statement), "another statement");
    assert!(matches!(verify_mixed_root(&keys, &leaves[..2], &bytes), Err(MixedError::Proof(_))), "a missing entry");
}

/// `tree::prove_tree` and `tree::root_keys`: a tree of three proofs at fan-in 2 has depth 2, its
/// root verifies under the key `root_keys` builds from one sample, and the native verifier takes
/// the statements in order and nothing else.
#[cfg(feature = "shared-preprocessed")]
#[test]
#[ignore]
fn library_tree_agrees_with_the_native_statement() {
    use z0_recursion::tree::{prove_tree, root_keys, NativeRootKeys, TreeParams};
    let (_, vk, proofs) = fib_proofs(3);
    let public: Vec<Vec<BabyBear>> = proofs.iter().map(|p| p.public_values.concat()).collect();
    let tp = TreeParams { fan_in: 2, ..TreeParams::EPOCH };
    let root = prove_tree::<NodeEngine>(&tp, &vk, proofs.clone());
    assert_eq!(root.depth, 2);
    let keys = root_keys::<NodeEngine>(&tp, &vk, proofs[0].clone(), 2);
    assert_eq!(keys[2].1.pre_hash, root.root.vk.pre_hash, "one root key per depth");
    let keys = NativeRootKeys { fan_in: 2, leaf_len: public[0].len(), keys };
    let bytes = root.root.bytes();
    assert_eq!(verify_root(&keys, &public, &bytes), Ok(()));
    let mut order = public.clone();
    order.swap(1, 2);
    assert_eq!(verify_root(&keys, &order, &bytes), Err(RootError::Statement));
    assert!(matches!(verify_root(&keys, &public[..2], &bytes), Err(RootError::Proof(_))));
}

/// The lanes of the final Horner evaluation agree with one point per row: the honest proof is
/// accepted with one point per row, with the chosen lanes and with lanes that leave some lanes
/// of the last block without a point. A wrong `p(x)` in a lane is refused, also in a lane
/// without a point.
#[test]
#[ignore]
fn lane_horner_agrees_with_row_horner() {
    let (_, vk, proofs) = fib_proofs(1);
    let fx = |lanes: usize| leaf::<SC>(&vk, proofs[0].clone(), false).with_lane_count(lanes);
    let probe = fx(0).with_lanes(true);
    let points = base_points(&probe.fl).len();
    let partial = (2..points).find(|l| points % l != 0).expect("a lane count that leaves a lane empty");
    for lanes in [0, probe.lanes, partial] {
        assert!(circuit_ok(&fx(lanes), |_| {}), "honest proof, lanes {lanes}");
    }
    let last = points.div_ceil(partial) - 1;
    for (lanes, block, lane) in [(probe.lanes, 0, 0), (partial, last, partial - 1)] {
        let mut bad = fx(lanes);
        bad.lane_tamper = Some((block, lane));
        assert!(!circuit_ok(&bad, |_| {}), "wrong p(x), lanes {lanes}, block {block}, lane {lane}");
    }
}

/// A tree of nodes over proofs of one shape: the leaf node over `Z0_LEAF_FANIN` payment proofs
/// (`Z0_PAYMENT_LEAF` as in [`payment_leaf_measure`]; the same proof repeated), then
/// `Z0_NODE_LEVELS` levels of nodes over `Z0_NODE_FANIN` copies of the proof below, then the
/// root wrap. Every node has the width of one verifier circuit.
#[cfg(feature = "shared-preprocessed")]
#[test]
#[ignore]
fn uniform_tree_measure() {
    let Ok(dir) = std::env::var("Z0_PAYMENT_LEAF") else {
        eprintln!("Z0_PAYMENT_LEAF not set: skipped");
        return;
    };
    let (vk, proof) = leaf_input(&std::path::PathBuf::from(dir));
    let levels = env_usize("Z0_NODE_LEVELS", 1);
    let log_height = env_usize("Z0_NODE_LOG_HEIGHT", 22);
    let k_whir = env_usize("Z0_K_WHIR", 3);
    let fan_in = env_usize("Z0_NODE_FANIN", 2);
    let mut payments = 1;
    // What the root verifier recomputes from the statements: the digest of every level.
    let digests = env_flag("Z0_PV_DIGEST", true);
    let mut expect = leaf_digest(&proof.public_values.concat()).to_vec();
    // One leaf circuit per payment: the only tree shape the native verifier knows.
    let (mut params, (mut vk, mut proof)) = {
        let fx = leaf::<SC>(&vk, proof, false);
        let cells = fx.describe("payment leaf");
        if env_usize("Z0_LEAF_PROVE", 1) == 0 {
            return;
        }
        let params = node_params(log_height, (cells >> log_height).next_power_of_two().max(64) * 2, k_whir);
        (params.clone(), prove_node(&format!("payment leaf ({cells} cells)"), &params, fx))
    };
    if digests {
        assert_eq!(proof.public_values.concat(), expect, "leaf digest");
    }
    for level in 1..=levels {
        payments *= fan_in;
        let node = UniformNode::<SC>::new((0..fan_in).map(|_| (&vk, proof.clone())).collect(), &opts());
        let cells = node.describe(&format!("uniform node, level {level}"));
        let w_stack = (cells >> log_height).next_power_of_two().max(64) * 2;
        params = node_params(log_height, w_stack, k_whir);
        (vk, proof) = prove_node(&format!("uniform node, level {level} ({fan_in} children, {payments} payments, {cells} cells)"), &params, node);
        if digests {
            expect = node_digest(&vec![expect; fan_in].concat()).to_vec();
            assert_eq!(proof.public_values.concat(), expect, "node digest, level {level}");
            eprintln!("uniform node, level {level}: public values are the digest the native side computes ({} elements)", expect.len());
        }
    }
    root_wrap(&params, &vk, proof, payments);
}

#[cfg(all(feature = "zk-inner", feature = "shared-preprocessed"))]
#[path = "verifier_circuit/zk_leaf.rs"]
mod zk_leaf;

#[path = "verifier_circuit/review.rs"]
mod review;

#[cfg(feature = "shared-preprocessed")]
#[path = "verifier_circuit/union_walk.rs"]
mod union_walk;
