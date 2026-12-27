//! z0 payment circuits (relation v2): dedicated AIRs on openvm-stark-backend v2.1.0.
//!
//! Components: Keccak-f[1600] (OpenVM's p3-keccak-air wrapper), the generic Keccak sponge
//! (SHA3-512, SHA3-256, SHAKE128, SHAKE256 with multi-block squeeze), the byte/assembler bus
//! layer, and Merkle paths (membership and origin trees).

pub mod aes;
pub mod aes_air;
pub mod assembler;
pub mod bus;
pub mod bytes;
pub mod checks;
pub mod d2air;
pub mod keccakf;
pub mod kem;
pub mod kem_air;
pub mod merkle;
pub mod mldsa;
pub mod mldsa_air;
pub mod mldsa_v1key;
pub mod narrow;
pub mod ntt;
pub mod p2commit;
pub mod payment;
pub mod prep_cache;
pub mod program;
pub mod programs;
pub mod prover;
pub mod sponge;
pub mod suite;
pub mod verifier;
pub mod wire;

use eyre::eyre;
use openvm_stark_backend::{
    keygen::{
        types::{MultiStarkProvingKey, MultiStarkVerifyingKey},
        MultiStarkKeygenBuilder,
    },
    proof::Proof,
    prover::{AirProvingContext, DeviceDataTransporter, ProvingContext},
    StarkEngine,
};
use openvm_stark_sdk::p3_baby_bear::BabyBear;

pub type F = BabyBear;

// The proof system configuration. Default: upstream stark-backend v2.1.0, 100-bit classical,
// non-ZK (suites PA2-D2 / PA2-V1). Feature `pqzk`: the z0 fork's `zk` build (pq128 + hiding +
// M3.4-M4), BabyBear^10 with Poseidon2-BabyBear-24 (suite PA2-D2-PQZK); this crate must then be
// built from the `pqzk/` workspace, which patches the stark-backend crates to the fork.
#[cfg(not(feature = "pqzk"))]
mod config {
    use openvm_stark_sdk::config::{
        app_params_with_100_bits_security,
        baby_bear_poseidon2::{BabyBearPoseidon2Config, BabyBearPoseidon2CpuEngine},
    };

    pub type SC = BabyBearPoseidon2Config;
    pub type Engine = BabyBearPoseidon2CpuEngine;
    /// The challenge (extension) field, BabyBear^4.
    pub type EF = openvm_stark_sdk::config::baby_bear_poseidon2::EF;
    /// Proof parameter set id (wallets compare it with the node's suite).
    pub const PARAMS_ID: &str = "upstream-100bit-ls20";

    /// Default (upstream, 100-bit classical, non-ZK) app parameters with the given stacked height.
    pub fn params(log_stacked_height: usize) -> openvm_stark_backend::SystemParams {
        app_params_with_100_bits_security(log_stacked_height)
    }

    /// [`params`]: the 100-bit preset at any height.
    pub fn try_params(log_stacked_height: usize) -> Option<openvm_stark_backend::SystemParams> {
        Some(params(log_stacked_height))
    }

    /// The parameters of a key mode: one set for every mode in this build.
    pub fn params_for(_mode: crate::payment::KeyMode, log_stacked_height: usize) -> openvm_stark_backend::SystemParams {
        params(log_stacked_height)
    }

    /// [`params_for`] as an option, like [`try_params`].
    pub fn try_params_for(_mode: crate::payment::KeyMode, log_stacked_height: usize) -> Option<openvm_stark_backend::SystemParams> {
        try_params(log_stacked_height)
    }

    /// No other sets in this build.
    pub fn listed_params(_mode: crate::payment::KeyMode) -> Vec<openvm_stark_backend::SystemParams> {
        Vec::new()
    }

    /// Peak GPU memory model (bytes): base + per input + per output, from measurements (see
    /// [`super::gpu_peak_bytes`]).
    pub const GPU_PEAK: (u64, u64, u64) = (2 << 30, 256 << 20, 128 << 20);

    /// The same model for D2N keys in this build.
    pub fn gpu_peak_d2n(shape: crate::payment::Shape) -> u64 {
        let (base, per_in, per_out) = GPU_PEAK;
        base + per_in * shape.n_in as u64 + per_out * shape.n_out as u64
    }

    /// Reward maturity `export_keys` writes by default: the suites' (PA2-V1 / PA2-D2).
    pub const SUITE_MATURITY: u64 = crate::payment::DEV_MATURITY;
}

#[cfg(feature = "pqzk")]
mod config {
    use openvm_stark_sdk::config::pq::{
        pq_app_params_fold2_list, pq_app_params_tuned, Pq128InnerConfig, PqCpuEngine, WhirTuning, PQ_LIST_M,
    };

    pub type SC = Pq128InnerConfig;
    pub type Engine = PqCpuEngine<SC>;
    /// The challenge (extension) field, BabyBear^10.
    pub type EF = openvm_stark_sdk::config::pq::Ef10;
    /// Proof parameter set id: the fork at 5b28f50 (`zk` = pq128 + hiding Merkle + masking, plus
    /// `shared-preprocessed` and `compact-proof`), M-QROM 128 app preset with WHIR folding factor
    /// 2 (`-k2`), every WHIR round in the list-decoding regime at multiplicity 4 (`-list4`).
    /// `-m5pre`: the M5 engine format before `coset-as-leaf`.
    /// The id names the build, not the key mode: suite `pa2-d2n-pqzk` (set a, coset leaves)
    /// shares it, and its pinned keys carry those parameters ([`crate::stacked_height_of`]).
    pub const PARAMS_ID: &str = "fork-pq128-zk-m5pre-k2-list4";

    /// The fork's M-QROM 128 app preset with folding factor 2 and WHIR queries up to the Johnson
    /// radius at multiplicity 4 (BabyBear^10, rate 1/4, final polynomial 2^10, zero grinding),
    /// checked by its PQ estimator. The estimator's 128 bits rest on the O(n) bound for mutual
    /// correlated agreement of BCHKS25, which is not refereed; with the refereed O(n^2) bound the
    /// same queries give about 118 bits.
    pub fn params(log_stacked_height: usize) -> openvm_stark_backend::SystemParams {
        pq_app_params_fold2_list(log_stacked_height, PQ_LIST_M).expect("the pq128 app preset meets its target")
    }

    /// [`params`], or `None` where the preset misses its target.
    pub fn try_params(log_stacked_height: usize) -> Option<openvm_stark_backend::SystemParams> {
        pq_app_params_fold2_list(log_stacked_height, PQ_LIST_M).ok()
    }

    /// The WHIR choice of suite `pa2-d2n-pqzk` (set a): the launch preset with multiplicity 5 in
    /// round 0 and 16 in the later rounds, stacked width bound 256 (queries 303 180 134 107 89).
    pub fn d2n_tuning(log_stacked_height: usize) -> WhirTuning {
        WhirTuning { log_stacked_height, first: 5, rest: 16, w_stack: 256, ..WhirTuning::LAUNCH }
    }

    /// The parameters of a key mode: the launch preset for V1 and D2; for D2N and D2G set a with one
    /// Merkle leaf per opened coset; for D2W the wide-rate choice at the given stacked height.
    pub fn params_for(mode: crate::payment::KeyMode, log_stacked_height: usize) -> openvm_stark_backend::SystemParams {
        try_params_for(mode, log_stacked_height).expect("the key mode's preset meets its target")
    }

    /// [`params_for`], or `None` where the preset misses its target.
    pub fn try_params_for(mode: crate::payment::KeyMode, log_stacked_height: usize) -> Option<openvm_stark_backend::SystemParams> {
        match mode {
            crate::payment::KeyMode::D2N | crate::payment::KeyMode::D2G => pq_app_params_tuned(d2n_tuning(log_stacked_height))
                .ok()
                .map(|p| p.with_leaf(openvm_stark_backend::MerkleLeaf::Coset)),
            crate::payment::KeyMode::D2W => pq_app_params_tuned(WhirTuning { log_stacked_height, ..D2G_WIDE_RATE })
                .ok()
                .map(|p| p.with_leaf(openvm_stark_backend::MerkleLeaf::Coset)),
            _ => try_params(log_stacked_height),
        }
    }

    /// The WHIR choice a D2G key may carry besides set a: rate 1/16, folding factor 3 and stacked
    /// height 2^19, multiplicity 3 in round 0 and 6 later (queries 147 91 68).
    pub const D2G_WIDE_RATE: WhirTuning =
        WhirTuning { log_stacked_height: 19, log_blowup: 4, k: 3, log_final_poly_len: 10, first: 3, rest: 6, w_stack: 256 };

    /// The parameter sets a key of `mode` may carry besides those of [`try_params_for`].
    pub fn listed_params(mode: crate::payment::KeyMode) -> Vec<openvm_stark_backend::SystemParams> {
        match mode {
            crate::payment::KeyMode::D2G => pq_app_params_tuned(D2G_WIDE_RATE)
                .ok()
                .map(|p| p.with_leaf(openvm_stark_backend::MerkleLeaf::Coset))
                .into_iter()
                .collect(),
            _ => Vec::new(),
        }
    }

    /// Peak GPU memory model (bytes): base + per input + per output. Measured on the RTX 4050
    /// (nvidia-smi peak, `serve`, key resident): 1 -> 2 3,361 MiB, 2 -> 2 4,513 MiB (so about
    /// 1.15 GiB per input); 8 -> 8 reached the 6 GiB device limit and proved only with WDDM paging
    /// (93 s instead of seconds), the first attempt failed. Output slope 0.3 GiB (not separable
    /// from these points, conservative), base fitted plus 0.25 GiB margin. On a 6 GiB device
    /// this puts 1 -> 1 .. 3 -> 2 on the GPU and 3 -> 5, 4 -> 2, 4 -> 4, 8 -> 8 on the CPU.
    pub const GPU_PEAK: (u64, u64, u64) = (1894 << 20, 1178 << 20, 307 << 20);

    /// Peak GPU memory of suite `pa2-d2n-pqzk` (narrow circuits, set a, coset leaves). Measured
    /// on the RTX 4050 with two outputs: the largest ballast under which the proof still runs,
    /// bisected to 128 MiB, gives 2,380 / 3,530 / 3,788 / 4,477 MiB for 1 .. 4 inputs (plus
    /// 128 MiB here); 5 -> 2 does not run in 5,509 MiB. Above 4 inputs: from 6 GiB with the
    /// launch slope per input. Each output above two: the launch slope per output.
    pub fn gpu_peak_d2n(shape: crate::payment::Shape) -> u64 {
        const MIB: [u64; 4] = [2508, 3658, 3916, 4605];
        let ins = match shape.n_in {
            n @ 1..=4 => MIB[n - 1] << 20,
            n => (6 << 30) + (GPU_PEAK.1 * (n as u64 - 5)),
        };
        ins + GPU_PEAK.2 * (shape.n_out as u64).saturating_sub(2)
    }

    /// Reward maturity `export_keys` writes by default: the mainnet suite's (one week at 30 s).
    pub const SUITE_MATURITY: u64 = crate::payment::MAINNET_MATURITY;
}

pub use config::{listed_params, params, params_for, try_params, try_params_for, Engine, EF, PARAMS_ID, SC, SUITE_MATURITY};
#[cfg(feature = "pqzk")]
pub use config::{d2n_tuning, D2G_WIDE_RATE};

/// Peak GPU memory of one proof of `shape` with this build's configuration (the CUDA prover,
/// log stacked height 20), with a margin: a prover choosing its device (`--device auto`) proves
/// a shape on the GPU only if this fits the device's memory, else on the CPU.
pub fn gpu_peak_bytes(shape: payment::Shape) -> u64 {
    gpu_peak_bytes_for(payment::KeyMode::D2, shape)
}

/// [`gpu_peak_bytes`] for the keys of `mode`.
pub fn gpu_peak_bytes_for(mode: payment::KeyMode, shape: payment::Shape) -> u64 {
    // D2G and D2W are sized by the D2N model
    if matches!(mode, payment::KeyMode::D2N | payment::KeyMode::D2G | payment::KeyMode::D2W) {
        return config::gpu_peak_d2n(shape);
    }
    let (base, per_in, per_out) = config::GPU_PEAK;
    base + per_in * shape.n_in as u64 + per_out * shape.n_out as u64
}

/// The CPU engine of this build's configuration with the given stacked height.
pub fn engine(log_stacked_height: usize) -> Engine {
    StarkEngine::new(params(log_stacked_height))
}

/// The stacked heights a shape's key may have. A suite's key carries its parameters, which must
/// be this build's parameters of the key mode at one of these heights (the launch suites use 20
/// for every shape).
pub const STACKED_HEIGHTS: std::ops::RangeInclusive<usize> = 17..=22;

/// The stacked height of `vk`, a key of `mode`, refused unless its parameters are exactly this
/// build's parameters of that mode at that height (so a key can never select other parameters).
/// The launch preset is the 128-bit one only in the pqzk build; elsewhere it is the 100-bit
/// legacy preset.
pub fn stacked_height_of(vk: &MultiStarkVerifyingKey<SC>, mode: payment::KeyMode) -> Result<usize, String> {
    let p = params_of(vk, mode)?;
    Ok(p.l_skip + p.n_stack)
}

/// The parameters of `vk`, a key of `mode`: the mode's preset at one of [`STACKED_HEIGHTS`] or one
/// of its [`listed_params`], else refused.
pub fn params_of(vk: &MultiStarkVerifyingKey<SC>, mode: payment::KeyMode) -> Result<openvm_stark_backend::SystemParams, String> {
    let p = &vk.inner.params;
    let h = p.l_skip + p.n_stack;
    let preset = STACKED_HEIGHTS.contains(&h).then(|| try_params_for(mode, h)).flatten();
    if preset.as_ref() == Some(p) || listed_params(mode).contains(p) {
        return Ok(p.clone());
    }
    Err("the verifying key's parameters are not this build's preset".into())
}

/// The engine for proofs and verification under `vk`, a key of `mode` ([`crate::params_of`]).
pub fn engine_of(vk: &MultiStarkVerifyingKey<SC>, mode: payment::KeyMode) -> Result<Engine, String> {
    Ok(StarkEngine::new(params_of(vk, mode)?))
}

/// The CPU engine of a key mode's parameters ([`params_for`]).
pub fn engine_for(mode: payment::KeyMode, log_stacked_height: usize) -> Engine {
    StarkEngine::new(params_for(mode, log_stacked_height))
}

/// Keys of `airs` with every AIR required, so a proof that leaves one out is refused (upstream
/// `StarkEngine::keygen` makes them all optional).
pub fn keygen(
    engine: &Engine,
    airs: &[openvm_stark_backend::AirRef<SC>],
) -> (MultiStarkProvingKey<SC>, MultiStarkVerifyingKey<SC>) {
    let mut b = MultiStarkKeygenBuilder::new(engine.config().clone());
    for air in airs {
        b.add_required_air(air.clone());
    }
    #[cfg(feature = "keccak-gkr")]
    b.set_keccak_links(keccak_links(airs));
    let pk = b.generate_pk().expect("keygen");
    let vk = pk.get_vk();
    (pk, vk)
}

/// The Keccak GKR links of the narrow sponges with `gkr` among `airs`, in AIR order.
#[cfg(feature = "keccak-gkr")]
pub fn keccak_links(airs: &[openvm_stark_backend::AirRef<SC>]) -> Vec<openvm_stark_backend::zk::keccak_link::KeccakLink> {
    airs.iter()
        .enumerate()
        .filter_map(|(i, a)| {
            let s = a.as_any().downcast_ref::<narrow::NarrowSpongeAir>().filter(|s| s.gkr)?;
            let (pre, post) = s.keccak_limbs();
            Some(openvm_stark_backend::zk::keccak_link::KeccakLink { air: i, pre, post })
        })
        .collect()
}

/// Keygen + prove + verify of a built program. Returns the proof or the first error.
pub fn prove_and_verify(engine: &Engine, built: program::Built) -> eyre::Result<Proof<SC>> {
    prove_raw(engine, built.airs, built.traces)
}

/// Keygen + prove + verify of explicit AIRs and (trace, public values) pairs.
pub fn prove_raw(
    engine: &Engine,
    airs: Vec<openvm_stark_backend::AirRef<SC>>,
    traces: Vec<(openvm_stark_backend::p3_matrix::dense::RowMajorMatrix<F>, Vec<F>)>,
) -> eyre::Result<Proof<SC>> {
    let built = program::Built { airs, traces, names: vec![], byte_tally: Default::default(), xor: None };
    let (pk, vk) = keygen(engine, &built.airs);
    let d_pk = engine.device().transport_pk_to_device(&pk);
    let ctx = ProvingContext::new(
        built
            .traces
            .into_iter()
            .map(|(t, pv)| AirProvingContext::simple(t, pv))
            .enumerate()
            .collect(),
    );
    let proof = engine.prove(&d_pk, ctx).map_err(|e| eyre!("prover: {e:?}"))?;
    engine.verify(&vk, &proof).map_err(|e| eyre!("verifier: {e}"))?;
    Ok(proof)
}

/// Run the backend's constraint/interaction debugger (panics with the failing AIR and row).
pub fn debug_raw(
    engine: &Engine,
    airs: Vec<openvm_stark_backend::AirRef<SC>>,
    traces: Vec<(openvm_stark_backend::p3_matrix::dense::RowMajorMatrix<F>, Vec<F>)>,
) {
    let ctx = ProvingContext::new(
        traces.into_iter().map(|(t, pv)| AirProvingContext::simple(t, pv)).enumerate().collect(),
    );
    engine.debug(&airs, &ctx);
}

/// True when this build's packed field arithmetic and hashing give the fixed digest on this CPU
/// (computed once). A build made with AVX2 or AVX-512 lanes that fails it must not prove here.
#[cfg(feature = "pqzk")]
pub fn arith_self_check() -> bool {
    openvm_cpu_backend::self_check::self_check()
}
