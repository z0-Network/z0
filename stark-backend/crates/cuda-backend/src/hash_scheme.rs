use openvm_cuda_common::{d_buffer::DeviceBuffer, error::CudaError, stream::GpuDeviceCtx};
use openvm_stark_backend::{StarkProtocolConfig, SystemParams};
#[cfg(feature = "baby-bear-bn254-poseidon2")]
use openvm_stark_sdk::config::baby_bear_bn254_poseidon2::{
    BabyBearBn254Poseidon2Config, Digest as Bn254Digest,
};
#[cfg(not(feature = "pq128"))]
use openvm_stark_sdk::config::baby_bear_poseidon2::BabyBearPoseidon2Config;
use serde::{de::DeserializeOwned, Serialize};

#[cfg(feature = "baby-bear-bn254-poseidon2")]
use crate::{
    bn254_sponge::MultiFieldTranscriptGpu,
    cuda::bn254_merkle_tree::{
        bn254_poseidon2_adjacent_compress_layer, bn254_poseidon2_compressing_row_hashes,
        bn254_poseidon2_compressing_row_hashes_ext,
    },
};
use crate::{
    cuda::merkle_tree::{
        poseidon2_adjacent_compress_layer, poseidon2_compressing_row_hashes,
        poseidon2_compressing_row_hashes_ext,
    },
    merkle_tree::BatchQueryMerkle,
    sponge::{DuplexSpongeGpu, GpuFiatShamirTranscript},
    types::{Digest as BabyBearPoseidon2Digest, EF, F},
};

/// Dispatch trait for GPU Merkle hash kernels.
///
/// Each implementation routes the three kernel entry points
/// (`compress_rows`, `compress_rows_ext`, `compress_layer`) to the
/// appropriate CUDA FFI wrappers, and declares the concrete `Digest` type
/// those kernels produce.
pub trait GpuMerkleHash: Copy + Clone + Send + Sync + 'static {
    type Digest: Copy
        + Clone
        + PartialEq
        + Send
        + Sync
        + Serialize
        + DeserializeOwned
        + BatchQueryMerkle
        + 'static;

    /// Compress rows of a base-field matrix into digest leaves.
    ///
    /// # Safety
    ///
    /// `out` must be allocated with capacity `query_stride` and `matrix` must
    /// contain `width * query_stride * (1 << log_rows_per_query)` valid elements.
    unsafe fn compress_rows(
        out: &mut DeviceBuffer<Self::Digest>,
        matrix: &DeviceBuffer<F>,
        width: usize,
        query_stride: usize,
        log_rows_per_query: usize,
        device_ctx: &GpuDeviceCtx,
    ) -> Result<(), CudaError>;

    /// Compress rows of an extension-field matrix into digest leaves.
    ///
    /// # Safety
    ///
    /// `out` must be allocated with capacity `query_stride` and `matrix` must
    /// contain `width * query_stride * (1 << log_rows_per_query)` valid elements.
    unsafe fn compress_rows_ext(
        out: &mut DeviceBuffer<Self::Digest>,
        matrix: &DeviceBuffer<EF>,
        width: usize,
        query_stride: usize,
        log_rows_per_query: usize,
        device_ctx: &GpuDeviceCtx,
    ) -> Result<(), CudaError>;

    /// Compress adjacent pairs of digests to build an inner Merkle layer.
    ///
    /// # Safety
    ///
    /// `output` must be allocated with capacity `output_size`, `prev_layer` must
    /// contain at least `output_size * 2` valid elements, and the two buffers
    /// must not overlap.
    unsafe fn compress_layer(
        output: &mut DeviceBuffer<Self::Digest>,
        prev_layer: &DeviceBuffer<Self::Digest>,
        output_size: usize,
        device_ctx: &GpuDeviceCtx,
    ) -> Result<(), CudaError>;

    /// z0 fork, hiding Merkle: as [Self::compress_rows] with salted leaves
    /// H(row_r || salts[r mod query_stride]) (salts row-major query_stride x salt_width base
    /// coefficients). Unsupported (error) unless a scheme implements it.
    ///
    /// # Safety
    ///
    /// As [Self::compress_rows]; salts holds query_stride * salt_width elements.
    #[allow(clippy::too_many_arguments)]
    unsafe fn compress_rows_salted(
        _out: &mut DeviceBuffer<Self::Digest>,
        _matrix: &DeviceBuffer<F>,
        _width: usize,
        _query_stride: usize,
        _log_rows_per_query: usize,
        _salts: &DeviceBuffer<F>,
        _salt_width: usize,
        _device_ctx: &GpuDeviceCtx,
    ) -> Result<(), CudaError> {
        Err(CudaError::new(1))
    }

    /// Coset leaves: one digest per query group over its `2^log_rows_per_query` rows in order,
    /// then its salt, if any. Unsupported (error) unless a scheme implements it.
    ///
    /// # Safety
    ///
    /// As [Self::compress_rows]; salts, if given, hold query_stride * salt_width elements.
    unsafe fn compress_cosets(
        _out: &mut DeviceBuffer<Self::Digest>,
        _matrix: &DeviceBuffer<F>,
        _width: usize,
        _query_stride: usize,
        _log_rows_per_query: usize,
        _salts: Option<(&DeviceBuffer<F>, usize)>,
        _device_ctx: &GpuDeviceCtx,
    ) -> Result<(), CudaError> {
        Err(CudaError::new(1))
    }
}

/// Binding trait that couples a `StarkProtocolConfig`, a Merkle hash scheme,
/// and a transcript type into a single coherent GPU proving configuration.
pub trait GpuHashScheme: Copy + Clone + Send + Sync + 'static {
    type SC: StarkProtocolConfig<F = F, EF = EF, Digest = Self::Digest>;
    type Digest: Copy
        + Clone
        + PartialEq
        + Send
        + Sync
        + Serialize
        + DeserializeOwned
        + BatchQueryMerkle
        + 'static;
    type Transcript: GpuFiatShamirTranscript<Self::SC> + Default + Clone + Send + Sync + 'static;
    type MerkleHash: GpuMerkleHash<Digest = Self::Digest>;

    fn default_config(params: SystemParams) -> Self::SC;

    fn default_transcript() -> Self::Transcript;
}

// ---------------------------------------------------------------------------
// Poseidon2 / BabyBear concrete implementations
// ---------------------------------------------------------------------------

/// Poseidon2 Merkle hash over BabyBear — delegates to the existing CUDA FFI.
///
/// z0 fork, GPU PQ: with feature `pq128` the kernels are Poseidon2-BabyBear-24 with 16-element
/// digests and node domain tag (`P24MerkleHasher`), and `Digest` = `P24Digest`.
#[derive(Clone, Copy, Debug, Default)]
pub struct Poseidon2MerkleHash;

impl GpuMerkleHash for Poseidon2MerkleHash {
    type Digest = BabyBearPoseidon2Digest;

    unsafe fn compress_rows(
        out: &mut DeviceBuffer<Self::Digest>,
        matrix: &DeviceBuffer<F>,
        width: usize,
        query_stride: usize,
        log_rows_per_query: usize,
        device_ctx: &GpuDeviceCtx,
    ) -> Result<(), CudaError> {
        poseidon2_compressing_row_hashes(
            out,
            matrix,
            width,
            query_stride,
            log_rows_per_query,
            device_ctx.stream.as_raw(),
        )
    }

    unsafe fn compress_rows_ext(
        out: &mut DeviceBuffer<Self::Digest>,
        matrix: &DeviceBuffer<EF>,
        width: usize,
        query_stride: usize,
        log_rows_per_query: usize,
        device_ctx: &GpuDeviceCtx,
    ) -> Result<(), CudaError> {
        poseidon2_compressing_row_hashes_ext(
            out,
            matrix,
            width,
            query_stride,
            log_rows_per_query,
            device_ctx.stream.as_raw(),
        )
    }

    unsafe fn compress_layer(
        output: &mut DeviceBuffer<Self::Digest>,
        prev_layer: &DeviceBuffer<Self::Digest>,
        output_size: usize,
        device_ctx: &GpuDeviceCtx,
    ) -> Result<(), CudaError> {
        poseidon2_adjacent_compress_layer(
            output,
            prev_layer,
            output_size,
            device_ctx.stream.as_raw(),
        )
    }

    unsafe fn compress_rows_salted(
        out: &mut DeviceBuffer<Self::Digest>,
        matrix: &DeviceBuffer<F>,
        width: usize,
        query_stride: usize,
        log_rows_per_query: usize,
        salts: &DeviceBuffer<F>,
        salt_width: usize,
        device_ctx: &GpuDeviceCtx,
    ) -> Result<(), CudaError> {
        crate::cuda::merkle_tree::poseidon2_salted_row_hashes(
            out,
            matrix,
            width,
            query_stride,
            log_rows_per_query,
            salts,
            salt_width,
            device_ctx.stream.as_raw(),
        )
    }

    unsafe fn compress_cosets(
        out: &mut DeviceBuffer<Self::Digest>,
        matrix: &DeviceBuffer<F>,
        width: usize,
        query_stride: usize,
        log_rows_per_query: usize,
        salts: Option<(&DeviceBuffer<F>, usize)>,
        device_ctx: &GpuDeviceCtx,
    ) -> Result<(), CudaError> {
        crate::cuda::merkle_tree::poseidon2_coset_hashes(
            out,
            matrix,
            width,
            query_stride,
            log_rows_per_query,
            salts,
            device_ctx.stream.as_raw(),
        )
    }
}

/// BabyBear Poseidon2 hash scheme — the only scheme implemented in this crate.
#[cfg(not(feature = "pq128"))]
#[derive(Clone, Copy, Debug, Default)]
pub struct BabyBearPoseidon2HashScheme;

#[cfg(not(feature = "pq128"))]
impl GpuHashScheme for BabyBearPoseidon2HashScheme {
    type SC = BabyBearPoseidon2Config;
    type Digest = BabyBearPoseidon2Digest;
    type Transcript = DuplexSpongeGpu;
    type MerkleHash = Poseidon2MerkleHash;

    fn default_config(params: SystemParams) -> Self::SC {
        Self::SC::default_from_params(params)
    }

    fn default_transcript() -> Self::Transcript {
        Self::Transcript::default()
    }
}

#[cfg(not(feature = "pq128"))]
pub type DefaultHashScheme = BabyBearPoseidon2HashScheme;

/// z0 fork, GPU PQ (feature pq128): the PQ inner configuration Pq128InnerConfig
/// (BabyBear^10, Poseidon2-BabyBear-24 rate 8 / capacity 16, 16-element digests). The transcript
/// is the GPU duplex sponge over the same width-24 permutation (identical to the CPU
/// P24DuplexSponge).
#[cfg(feature = "pq128")]
#[derive(Clone, Copy, Debug, Default)]
pub struct Pq128HashScheme;

#[cfg(feature = "pq128")]
impl GpuHashScheme for Pq128HashScheme {
    type SC = openvm_stark_sdk::config::pq::Pq128InnerConfig;
    type Digest = BabyBearPoseidon2Digest;
    type Transcript = DuplexSpongeGpu;
    type MerkleHash = Poseidon2MerkleHash;

    fn default_config(params: SystemParams) -> Self::SC {
        Self::SC::default_from_params(params)
    }

    fn default_transcript() -> Self::Transcript {
        Self::Transcript::default()
    }
}

#[cfg(feature = "pq128")]
pub type DefaultHashScheme = Pq128HashScheme;

// ---------------------------------------------------------------------------
// BN254 Poseidon2 concrete implementations
// ---------------------------------------------------------------------------

#[cfg(feature = "baby-bear-bn254-poseidon2")]
/// BN254 Poseidon2 Merkle hash — delegates to the BN254 CUDA FFI.
#[derive(Clone, Copy, Debug, Default)]
pub struct Bn254Poseidon2MerkleHash;

#[cfg(feature = "baby-bear-bn254-poseidon2")]
impl GpuMerkleHash for Bn254Poseidon2MerkleHash {
    // `Bn254Digest` from stark-sdk = `[Bn254Scalar; 1]`, which is the same concrete type as
    // `Bn254Digest` in `cuda::bn254_merkle_tree` — both are type aliases for `[p3_bn254::Bn254;
    // 1]`.
    type Digest = Bn254Digest;

    unsafe fn compress_rows(
        out: &mut DeviceBuffer<Self::Digest>,
        matrix: &DeviceBuffer<F>,
        width: usize,
        query_stride: usize,
        log_rows_per_query: usize,
        device_ctx: &GpuDeviceCtx,
    ) -> Result<(), CudaError> {
        bn254_poseidon2_compressing_row_hashes(
            out,
            matrix,
            width,
            query_stride,
            log_rows_per_query,
            device_ctx.stream.as_raw(),
        )
    }

    unsafe fn compress_rows_ext(
        out: &mut DeviceBuffer<Self::Digest>,
        matrix: &DeviceBuffer<EF>,
        width: usize,
        query_stride: usize,
        log_rows_per_query: usize,
        device_ctx: &GpuDeviceCtx,
    ) -> Result<(), CudaError> {
        bn254_poseidon2_compressing_row_hashes_ext(
            out,
            matrix,
            width,
            query_stride,
            log_rows_per_query,
            device_ctx.stream.as_raw(),
        )
    }

    unsafe fn compress_layer(
        output: &mut DeviceBuffer<Self::Digest>,
        prev_layer: &DeviceBuffer<Self::Digest>,
        output_size: usize,
        device_ctx: &GpuDeviceCtx,
    ) -> Result<(), CudaError> {
        bn254_poseidon2_adjacent_compress_layer(
            output,
            prev_layer,
            output_size,
            device_ctx.stream.as_raw(),
        )
    }
}

#[cfg(feature = "baby-bear-bn254-poseidon2")]
/// BabyBear + BN254 Poseidon2 hash scheme (Groth16-friendly transcript).
#[derive(Clone, Copy, Debug, Default)]
pub struct BabyBearBn254Poseidon2HashScheme;

#[cfg(feature = "baby-bear-bn254-poseidon2")]
impl GpuHashScheme for BabyBearBn254Poseidon2HashScheme {
    type SC = BabyBearBn254Poseidon2Config;
    type Digest = Bn254Digest;
    type Transcript = MultiFieldTranscriptGpu;
    type MerkleHash = Bn254Poseidon2MerkleHash;

    fn default_config(params: SystemParams) -> Self::SC {
        Self::SC::default_from_params(params)
    }

    fn default_transcript() -> Self::Transcript {
        Self::Transcript::default()
    }
}
