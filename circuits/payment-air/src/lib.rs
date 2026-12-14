//! z0 payment circuits (relation v2): dedicated AIRs on openvm-stark-backend v2.1.0.
//!
//! Components: Keccak-f[1600] (OpenVM's p3-keccak-air wrapper), the generic Keccak sponge
//! (SHA3-512, SHA3-256, SHAKE128, SHAKE256 with multi-block squeeze), the byte/assembler bus
//! layer, and Merkle paths (membership and origin trees). See DESIGN.md.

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
#[cfg(feature = "pqzk")]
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

    /// Peak GPU memory model (bytes): base + per input + per output, from measurements (see
    /// [`super::gpu_peak_bytes`]).
    pub const GPU_PEAK: (u64, u64, u64) = (2 << 30, 256 << 20, 128 << 20);

    /// Reward maturity `export_keys` writes by default: the suites' (PA2-V1 / PA2-D2).
    pub const SUITE_MATURITY: u64 = crate::payment::DEV_MATURITY;
}

#[cfg(feature = "pqzk")]
mod config {
    use openvm_stark_sdk::config::pq::{pq_app_params_fold2_list, Pq128InnerConfig, PqCpuEngine, PQ_LIST_M};

    pub type SC = Pq128InnerConfig;
    pub type Engine = PqCpuEngine<SC>;
    /// The challenge (extension) field, BabyBear^10.
    pub type EF = openvm_stark_sdk::config::pq::Ef10;
    /// Proof parameter set id: the fork at 5b28f50 (`zk` = pq128 + hiding Merkle + masking, plus
    /// `shared-preprocessed` and `compact-proof`), M-QROM 128 app preset with WHIR folding factor
    /// 2 (`-k2`), every WHIR round in the list-decoding regime at multiplicity 4 (`-list4`).
    /// `-m5pre`: the M5 engine format before `coset-as-leaf`.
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

    /// Peak GPU memory model (bytes): base + per input + per output. Measured on the RTX 4050
    /// (nvidia-smi peak, `serve`, key resident): 1 -> 2 3,361 MiB, 2 -> 2 4,513 MiB (so about
    /// 1.15 GiB per input); 8 -> 8 reached the 6 GiB device limit and proved only with WDDM paging
    /// (93 s instead of seconds), the first attempt failed. Output slope 0.3 GiB (not separable
    /// from these points, conservative), base fitted plus 0.25 GiB margin. On a 6 GiB device
    /// this puts 1 -> 1 .. 3 -> 2 on the GPU and 3 -> 5, 4 -> 2, 4 -> 4, 8 -> 8 on the CPU.
    pub const GPU_PEAK: (u64, u64, u64) = (1894 << 20, 1178 << 20, 307 << 20);

    /// Reward maturity `export_keys` writes by default: the mainnet suite's (one week at 30 s).
    pub const SUITE_MATURITY: u64 = crate::payment::MAINNET_MATURITY;
}

pub use config::{params, try_params, Engine, EF, PARAMS_ID, SC, SUITE_MATURITY};

/// Peak GPU memory of one proof of `shape` with this build's configuration (the CUDA prover,
/// log stacked height 20), with a margin: a prover choosing its device (`--device auto`) proves
/// a shape on the GPU only if this fits the device's memory, else on the CPU.
pub fn gpu_peak_bytes(shape: payment::Shape) -> u64 {
    let (base, per_in, per_out) = config::GPU_PEAK;
    base + per_in * shape.n_in as u64 + per_out * shape.n_out as u64
}

/// The CPU engine of this build's configuration with the given stacked height.
pub fn engine(log_stacked_height: usize) -> Engine {
    StarkEngine::new(params(log_stacked_height))
}

/// The stacked heights a shape's key may have. A suite's key carries its parameters, which must
/// be this build's preset at one of these heights (the launch suites use 20 for every shape).
pub const STACKED_HEIGHTS: std::ops::RangeInclusive<usize> = 17..=22;

/// The stacked height of `vk`, refused unless its parameters are exactly this build's preset at
/// that height (so a key can never select weaker parameters). The preset is the 128-bit one only
/// in the pqzk build; elsewhere it is the 100-bit legacy preset.
pub fn stacked_height_of(vk: &MultiStarkVerifyingKey<SC>) -> Result<usize, String> {
    let p = &vk.inner.params;
    let h = p.l_skip + p.n_stack;
    match STACKED_HEIGHTS.contains(&h).then(|| try_params(h)).flatten() {
        Some(preset) if preset == *p => Ok(h),
        _ => Err("the verifying key's parameters are not this build's preset".into()),
    }
}

/// The engine for proofs and verification under `vk` ([`stacked_height_of`]).
pub fn engine_for(vk: &MultiStarkVerifyingKey<SC>) -> Result<Engine, String> {
    Ok(engine(stacked_height_of(vk)?))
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
    let pk = b.generate_pk().expect("keygen");
    let vk = pk.get_vk();
    (pk, vk)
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
