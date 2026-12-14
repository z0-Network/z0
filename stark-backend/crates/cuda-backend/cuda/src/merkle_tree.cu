#include "fp.h"
#include "fpext.h"
#include "launcher.cuh"
#include "poseidon2.cuh"
#include <cstddef>
#include <cstdint>

struct digest_t {
    Fp cells[CELLS_OUT];
};

#ifndef Z0_PQ128
// This kernel computes the row hash of each row, and then computes the merkle root of `rows_per_query` strided rows at a time, where the stride is `height / rows_per_query`.
// - height = query_stride * 2^log_rows_per_query
// - blockDim.y = 2^log_rows_per_query
// - gridDim.y = 1
__global__ void poseidon2_compressing_row_hashes_kernel(
    digest_t *out,    // [query_stride]
    const Fp *matrix, // [width][height]
    size_t width,
    size_t height,
    size_t query_stride,
    size_t log_rows_per_query
) {
    extern __shared__ char smem[]; // Fp[CELLS_OUT][blockDim.y / 2 * blockDim.x]
    Fp *shared = reinterpret_cast<Fp *>(smem);
    const uint32_t shared_stride = blockDim.x * (blockDim.y >> 1);

    const uint32_t stride_idx = blockDim.x * blockIdx.x + threadIdx.x;
    uint32_t leaf_idx = threadIdx.y;
    const uint32_t row = leaf_idx * query_stride + stride_idx;

    size_t used = 0;
    Fp cells[CELLS];
#pragma unroll
    for (int i = 0; i < CELLS; i++) {
        cells[i] = Fp(0);
    }

    if (stride_idx < query_stride) {
        // compute row hash
        for (int col = 0; col < width; col++) {
            cells[used++] = matrix[col * height + row];
            if (used == CELLS_RATE) {
                poseidon2::poseidon2_mix(cells);
                used = 0;
            }
        }
        if (used != 0) {
            poseidon2::poseidon2_mix(cells);
        }
    }

    for (int layer = 0; layer < log_rows_per_query; ++layer) {
        uint32_t mask = (1 << (layer + 1)) - 1;
        auto shared_offset = ((leaf_idx >> (layer + 1)) << layer) * blockDim.x + threadIdx.x;
        if ((leaf_idx & mask) == (1 << layer)) {
#pragma unroll
            for (int i = 0; i < CELLS_OUT; i++) {
                shared[i * shared_stride + shared_offset] = cells[i];
            }
        }
        __syncthreads();
        if ((leaf_idx & mask) == 0) {
#pragma unroll
            for (int i = 0; i < CELLS_OUT; i++) {
                cells[CELLS_OUT + i] = shared[i * shared_stride + shared_offset];
            }
            poseidon2::poseidon2_mix(cells);
        }
        __syncthreads(); // Ensure all reads complete before next iteration's writes
    }

    if (leaf_idx == 0 && stride_idx < query_stride) {
#pragma unroll
        for (int i = 0; i < CELLS_OUT; i++) {
            out[stride_idx].cells[i] = cells[i];
        }
    }
}

__global__ void poseidon2_compressing_row_hashes_ext_kernel(
    digest_t *out,
    const FpExt *matrix,
    size_t width,
    size_t height,
    size_t query_stride,
    size_t log_rows_per_query
) {
    extern __shared__ char smem[]; // Fp[CELLS_OUT][blockDim.y / 2 * blockDim.x]
    Fp *shared = reinterpret_cast<Fp *>(smem);
    const uint32_t shared_stride = blockDim.x * (blockDim.y >> 1);

    const uint32_t stride_idx = blockDim.x * blockIdx.x + threadIdx.x;
    uint32_t leaf_idx = threadIdx.y;
    const uint32_t row = leaf_idx * query_stride + stride_idx;

    size_t used = 0;
    Fp cells[CELLS];
#pragma unroll
    for (int i = 0; i < CELLS; i++) {
        cells[i] = Fp(0);
    }

    if (stride_idx < query_stride) {
        // compute row hash
        for (int col = 0; col < width; col++) {
#pragma unroll
            // Extension field degree is 4
            for (int i = 0; i < 4; i++) {
                cells[used++] = matrix[col * height + row].elems[i];
            }
            if (used == CELLS_RATE) {
                poseidon2::poseidon2_mix(cells);
                used = 0;
            }
        }
        if (used != 0) {
            poseidon2::poseidon2_mix(cells);
        }
    }

    // This part is same as for poseidon2_compressing_row_hashes_kernel
    for (int layer = 0; layer < log_rows_per_query; ++layer) {
        uint32_t mask = (1 << (layer + 1)) - 1;
        auto shared_offset = ((leaf_idx >> (layer + 1)) << layer) * blockDim.x + threadIdx.x;
        if ((leaf_idx & mask) == (1 << layer)) {
#pragma unroll
            for (int i = 0; i < CELLS_OUT; i++) {
                shared[i * shared_stride + shared_offset] = cells[i];
            }
        }
        __syncthreads();
        if ((leaf_idx & mask) == 0) {
#pragma unroll
            for (int i = 0; i < CELLS_OUT; i++) {
                cells[CELLS_OUT + i] = shared[i * shared_stride + shared_offset];
            }
            poseidon2::poseidon2_mix(cells);
        }
        __syncthreads(); // Ensure all reads complete before next iteration's writes
    }

    if (leaf_idx == 0 && stride_idx < query_stride) {
#pragma unroll
        for (int i = 0; i < CELLS_OUT; i++) {
            out[stride_idx].cells[i] = cells[i];
        }
    }
}
static_assert(CELLS_RATE % 4 == 0, "CELLS_RATE must be multiple of FpExt degree (4)");

// Striding keeps memory coalesced with two cache lines within a warp
__global__ void poseidon2_strided_compress_layer_kernel(
    digest_t *output,
    const digest_t *prev_layer,
    size_t output_size,
    size_t stride
) {
    uint32_t gid = blockDim.x * blockIdx.x + threadIdx.x;
    if (gid >= output_size) {
        return;
    }
    uint32_t x = gid / stride;
    uint32_t y = gid % stride;

    Fp cells[CELLS];
    for (int i = 0; i < CELLS_OUT; i++) {
        cells[i] = prev_layer[2 * x * stride + y].cells[i];
        cells[i + CELLS_OUT] = prev_layer[(2 * x + 1) * stride + y].cells[i];
    }

    poseidon2::poseidon2_mix(cells);

    for (int i = 0; i < CELLS_OUT; i++) {
        output[gid].cells[i] = cells[i];
    }
}

#else // Z0_PQ128: Poseidon2-BabyBear-24 Merkle hash of Pq128InnerConfig (stark-backend hasher_p24)
//
// * Leaves: padding-free overwrite sponge, rate 8, zero initial state (P24Sponge LEAF_TAG = 0),
//   permutation after every 8 absorbed elements and once more if a partial block is pending;
//   digest = state[0..16]. Extension-field rows are absorbed coefficient by coefficient
//   (as_basis_coefficients_slice order), so an element may straddle two rate blocks.
// * Nodes: the same sponge with P24_NODE_TAG in the last capacity element, absorbing
//   left[0..8], left[8..16], right[0..8], right[8..16] (4 permutations), digest = state[0..16].

__device__ __forceinline__ void p24_compress(const Fp *left, const Fp *right, Fp *out) {
    Fp cells[CELLS];
#pragma unroll
    for (int i = 0; i < CELLS; i++) {
        cells[i] = Fp(0);
    }
    cells[CELLS - 1] = Fp(P24_NODE_TAG);
#pragma unroll 1
    for (int blk = 0; blk < 4; blk++) {
        const Fp *src = blk < 2 ? left + CELLS_RATE * blk : right + CELLS_RATE * (blk - 2);
#pragma unroll
        for (int i = 0; i < CELLS_RATE; i++) {
            cells[i] = src[i];
        }
        poseidon2::poseidon2_mix(cells);
    }
#pragma unroll
    for (int i = 0; i < CELLS_OUT; i++) {
        out[i] = cells[i];
    }
}

// Compress the 2^log_rows_per_query row digests of one query group inside the block (same
// shared-memory schedule as the default kernels). `digest` holds this thread's digest.
__device__ __forceinline__ void p24_subtree(
    Fp *digest,
    Fp *shared,
    uint32_t shared_stride,
    uint32_t leaf_idx,
    size_t log_rows_per_query
) {
    for (int layer = 0; layer < log_rows_per_query; ++layer) {
        uint32_t mask = (1 << (layer + 1)) - 1;
        auto shared_offset = ((leaf_idx >> (layer + 1)) << layer) * blockDim.x + threadIdx.x;
        if ((leaf_idx & mask) == (1 << layer)) {
#pragma unroll
            for (int i = 0; i < CELLS_OUT; i++) {
                shared[i * shared_stride + shared_offset] = digest[i];
            }
        }
        __syncthreads();
        if ((leaf_idx & mask) == 0) {
            Fp right[CELLS_OUT];
#pragma unroll
            for (int i = 0; i < CELLS_OUT; i++) {
                right[i] = shared[i * shared_stride + shared_offset];
            }
            p24_compress(digest, right, digest);
        }
        __syncthreads();
    }
}

__global__ void poseidon2_compressing_row_hashes_kernel(
    digest_t *out,    // [query_stride]
    const Fp *matrix, // [width][height]
    size_t width,
    size_t height,
    size_t query_stride,
    size_t log_rows_per_query
) {
    extern __shared__ char smem[]; // Fp[CELLS_OUT][blockDim.y / 2 * blockDim.x]
    Fp *shared = reinterpret_cast<Fp *>(smem);
    const uint32_t shared_stride = blockDim.x * (blockDim.y >> 1);

    const uint32_t stride_idx = blockDim.x * blockIdx.x + threadIdx.x;
    uint32_t leaf_idx = threadIdx.y;
    const uint32_t row = leaf_idx * query_stride + stride_idx;

    uint32_t used = 0;
    Fp cells[CELLS];
#pragma unroll
    for (int i = 0; i < CELLS; i++) {
        cells[i] = Fp(0);
    }
    cells[CELLS - 1] = Fp(P24_LEAF_TAG);

    if (stride_idx < query_stride) {
        for (size_t col = 0; col < width; col++) {
            cells[used++] = matrix[col * height + row];
            if (used == CELLS_RATE) {
                poseidon2::poseidon2_mix(cells);
                used = 0;
            }
        }
        if (used != 0) {
            poseidon2::poseidon2_mix(cells);
        }
    }

    p24_subtree(cells, shared, shared_stride, leaf_idx, log_rows_per_query);

    if (leaf_idx == 0 && stride_idx < query_stride) {
#pragma unroll
        for (int i = 0; i < CELLS_OUT; i++) {
            out[stride_idx].cells[i] = cells[i];
        }
    }
}

__global__ void poseidon2_compressing_row_hashes_ext_kernel(
    digest_t *out,
    const FpExt *matrix,
    size_t width,
    size_t height,
    size_t query_stride,
    size_t log_rows_per_query
) {
    extern __shared__ char smem[]; // Fp[CELLS_OUT][blockDim.y / 2 * blockDim.x]
    Fp *shared = reinterpret_cast<Fp *>(smem);
    const uint32_t shared_stride = blockDim.x * (blockDim.y >> 1);

    const uint32_t stride_idx = blockDim.x * blockIdx.x + threadIdx.x;
    uint32_t leaf_idx = threadIdx.y;
    const uint32_t row = leaf_idx * query_stride + stride_idx;

    uint32_t used = 0;
    Fp cells[CELLS];
#pragma unroll
    for (int i = 0; i < CELLS; i++) {
        cells[i] = Fp(0);
    }
    cells[CELLS - 1] = Fp(P24_LEAF_TAG);

    if (stride_idx < query_stride) {
        for (size_t col = 0; col < width; col++) {
            const Fp *coeffs = matrix[col * height + row].elems;
#pragma unroll
            for (int i = 0; i < FPEXT_DEGREE; i++) {
                cells[used++] = coeffs[i];
                if (used == CELLS_RATE) {
                    poseidon2::poseidon2_mix(cells);
                    used = 0;
                }
            }
        }
        if (used != 0) {
            poseidon2::poseidon2_mix(cells);
        }
    }

    p24_subtree(cells, shared, shared_stride, leaf_idx, log_rows_per_query);

    if (leaf_idx == 0 && stride_idx < query_stride) {
#pragma unroll
        for (int i = 0; i < CELLS_OUT; i++) {
            out[stride_idx].cells[i] = cells[i];
        }
    }
}

__global__ void poseidon2_strided_compress_layer_kernel(
    digest_t *output,
    const digest_t *prev_layer,
    size_t output_size,
    size_t stride
) {
    uint32_t gid = blockDim.x * blockIdx.x + threadIdx.x;
    if (gid >= output_size) {
        return;
    }
    uint32_t x = gid / stride;
    uint32_t y = gid % stride;

    Fp left[CELLS_OUT], right[CELLS_OUT], res[CELLS_OUT];
#pragma unroll
    for (int i = 0; i < CELLS_OUT; i++) {
        left[i] = prev_layer[2 * x * stride + y].cells[i];
        right[i] = prev_layer[(2 * x + 1) * stride + y].cells[i];
    }
    p24_compress(left, right, res);
#pragma unroll
    for (int i = 0; i < CELLS_OUT; i++) {
        output[gid].cells[i] = res[i];
    }
}

#endif // Z0_PQ128

// ---------------------------------------------------------------------------------------------
// z0 fork, hiding Merkle (feature `hiding-merkle`, required by `zk`): salted leaves
//   leaf(r) = H(row_r || salt_{r mod query_stride})
// (stark-backend `hiding::salted_leaf_input`). `salts` is row-major [query_stride][salt_width]
// in base-field coefficients (an extension-field salt is its basis coefficients in order); the
// salt follows the row in the same sponge, and the tree above the leaves is unchanged. The query
// group of row `leaf_idx * query_stride + stride_idx` is `stride_idx`. Works for both builds.
// ---------------------------------------------------------------------------------------------

#ifndef Z0_PQ128
// Default build: the in-block query-group subtree of the default kernels (TruncatedPermutation
// node on cells[0..16]).
__device__ __forceinline__ void salted_subtree(
    Fp *cells,
    Fp *shared,
    uint32_t shared_stride,
    uint32_t leaf_idx,
    size_t log_rows_per_query
) {
    for (int layer = 0; layer < log_rows_per_query; ++layer) {
        uint32_t mask = (1 << (layer + 1)) - 1;
        auto shared_offset = ((leaf_idx >> (layer + 1)) << layer) * blockDim.x + threadIdx.x;
        if ((leaf_idx & mask) == (1 << layer)) {
#pragma unroll
            for (int i = 0; i < CELLS_OUT; i++) {
                shared[i * shared_stride + shared_offset] = cells[i];
            }
        }
        __syncthreads();
        if ((leaf_idx & mask) == 0) {
#pragma unroll
            for (int i = 0; i < CELLS_OUT; i++) {
                cells[CELLS_OUT + i] = shared[i * shared_stride + shared_offset];
            }
            poseidon2::poseidon2_mix(cells);
        }
        __syncthreads();
    }
}
#else
__device__ __forceinline__ void salted_subtree(
    Fp *cells,
    Fp *shared,
    uint32_t shared_stride,
    uint32_t leaf_idx,
    size_t log_rows_per_query
) {
    p24_subtree(cells, shared, shared_stride, leaf_idx, log_rows_per_query);
}
#endif

__global__ void poseidon2_salted_row_hashes_kernel(
    digest_t *out,    // [query_stride]
    const Fp *matrix, // [width][height]
    size_t width,
    size_t height,
    size_t query_stride,
    size_t log_rows_per_query,
    const Fp *salts, // [query_stride][salt_width]
    size_t salt_width
) {
    extern __shared__ char smem[]; // Fp[CELLS_OUT][blockDim.y / 2 * blockDim.x]
    Fp *shared = reinterpret_cast<Fp *>(smem);
    const uint32_t shared_stride = blockDim.x * (blockDim.y >> 1);

    const uint32_t stride_idx = blockDim.x * blockIdx.x + threadIdx.x;
    uint32_t leaf_idx = threadIdx.y;
    const uint32_t row = leaf_idx * query_stride + stride_idx;

    uint32_t used = 0;
    Fp cells[CELLS];
#pragma unroll
    for (int i = 0; i < CELLS; i++) {
        cells[i] = Fp(0);
    }
#ifdef Z0_PQ128
    cells[CELLS - 1] = Fp(P24_LEAF_TAG);
#endif

    if (stride_idx < query_stride) {
        for (size_t col = 0; col < width; col++) {
            cells[used++] = matrix[col * height + row];
            if (used == CELLS_RATE) {
                poseidon2::poseidon2_mix(cells);
                used = 0;
            }
        }
        const Fp *salt = salts + size_t(stride_idx) * salt_width;
        for (size_t i = 0; i < salt_width; i++) {
            cells[used++] = salt[i];
            if (used == CELLS_RATE) {
                poseidon2::poseidon2_mix(cells);
                used = 0;
            }
        }
        if (used != 0) {
            poseidon2::poseidon2_mix(cells);
        }
    }

    salted_subtree(cells, shared, shared_stride, leaf_idx, log_rows_per_query);

    if (leaf_idx == 0 && stride_idx < query_stride) {
#pragma unroll
        for (int i = 0; i < CELLS_OUT; i++) {
            out[stride_idx].cells[i] = cells[i];
        }
    }
}

extern "C" int _poseidon2_salted_row_hashes(
    digest_t *out,
    const Fp *matrix,
    size_t width,
    size_t query_stride,
    size_t log_rows_per_query,
    const Fp *salts,
    size_t salt_width,
    cudaStream_t stream
) {
    if (log_rows_per_query > 10) {
        return cudaErrorInvalidValue;
    }
    size_t block_y = size_t{1} << log_rows_per_query;
    size_t threads_x = std::max<size_t>(1, size_t{512} / block_y);
    auto [grid, block] = kernel_launch_params(query_stride, threads_x);
    block.y = block_y;
    size_t shared_stride = block.x * div_ceil(block.y, 2);
    size_t shmem_bytes = CELLS_OUT * shared_stride * sizeof(Fp);
    auto height = query_stride << log_rows_per_query;

    poseidon2_salted_row_hashes_kernel<<<grid, block, shmem_bytes, stream>>>(
        out, matrix, width, height, query_stride, log_rows_per_query, salts, salt_width
    );
    return CHECK_KERNEL();
}

// Coset leaves: the digest of query group g is one sponge hash of its 2^log_rows_per_query rows
// g + t * query_stride in order, then its salt (salt_width may be 0). Same sponge as the row
// leaves, so a group of one row is the row leaf.
__global__ void poseidon2_coset_hashes_kernel(
    digest_t *out,    // [query_stride]
    const Fp *matrix, // [width][height]
    size_t width,
    size_t height,
    size_t query_stride,
    size_t log_rows_per_query,
    const Fp *salts, // [query_stride][salt_width]
    size_t salt_width
) {
    const size_t g = size_t(blockDim.x) * blockIdx.x + threadIdx.x;
    if (g >= query_stride) {
        return;
    }
    uint32_t used = 0;
    Fp cells[CELLS];
#pragma unroll
    for (int i = 0; i < CELLS; i++) {
        cells[i] = Fp(0);
    }
#ifdef Z0_PQ128
    cells[CELLS - 1] = Fp(P24_LEAF_TAG);
#endif
    const size_t rows = size_t{1} << log_rows_per_query;
    for (size_t t = 0; t < rows; t++) {
        const Fp *col0 = matrix + t * query_stride + g;
        for (size_t col = 0; col < width; col++) {
            cells[used++] = col0[col * height];
            if (used == CELLS_RATE) {
                poseidon2::poseidon2_mix(cells);
                used = 0;
            }
        }
    }
    const Fp *salt = salts + g * salt_width;
    for (size_t i = 0; i < salt_width; i++) {
        cells[used++] = salt[i];
        if (used == CELLS_RATE) {
            poseidon2::poseidon2_mix(cells);
            used = 0;
        }
    }
    if (used != 0) {
        poseidon2::poseidon2_mix(cells);
    }
#pragma unroll
    for (int i = 0; i < CELLS_OUT; i++) {
        out[g].cells[i] = cells[i];
    }
}

extern "C" int _poseidon2_coset_hashes(
    digest_t *out,
    const Fp *matrix,
    size_t width,
    size_t query_stride,
    size_t log_rows_per_query,
    const Fp *salts,
    size_t salt_width,
    cudaStream_t stream
) {
    if (log_rows_per_query > 10 || (salt_width != 0 && salts == nullptr)) {
        return cudaErrorInvalidValue;
    }
    auto [grid, block] = kernel_launch_params(query_stride, 256);
    auto height = query_stride << log_rows_per_query;
    poseidon2_coset_hashes_kernel<<<grid, block, 0, stream>>>(
        out, matrix, width, height, query_stride, log_rows_per_query, salts, salt_width
    );
    return CHECK_KERNEL();
}

/*
query[0][0,...layers-1]
query[1][0,...layers-1]
...
query[k][0,...layers-1]
*/
__global__ void query_digest_layers(
    Fp *d_digest_matrix,          // Fp*, also Digest: CELLS_OUT=8 Fp elements
    const uint64_t *d_layers_ptr, // array of Digest layers
    uint64_t *d_indices,          // uint64_t*, indices to query, size = num_query * num_layer
    uint64_t num_query,           // e.g. 100
    uint64_t num_layer
) // e.g. 23
{
    const uint32_t ELEM_PER_DIGEST = CELLS_OUT; // 8 * Fp
    uint64_t gidx = blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t layer_idx = gidx / ELEM_PER_DIGEST;
    uint64_t elem_offset = gidx % ELEM_PER_DIGEST; // thread group: [0,..7]
    uint64_t query_idx = blockIdx.y;               // [0, num_query -1]
    if (layer_idx >= num_layer) {                  // [0, layers - 1]
        return;
    }

    Fp *d_layer = (Fp *)d_layers_ptr[layer_idx];
    uint64_t digest_offset = d_indices[query_idx * num_layer + layer_idx];
    Fp digest_elem = d_layer[digest_offset * ELEM_PER_DIGEST + elem_offset];
    // now each thread get 1/ELEM_PER_DIGEST of the digest

    uint64_t output_query_offset = query_idx * num_layer * ELEM_PER_DIGEST;
    uint64_t output_layer_offset = layer_idx * ELEM_PER_DIGEST + elem_offset;
    d_digest_matrix[output_query_offset + output_layer_offset] = digest_elem;
}

// LAUNCHERS

extern "C" int _poseidon2_compressing_row_hashes(
    digest_t *out,
    const Fp *matrix,
    size_t width,
    size_t query_stride,
    size_t log_rows_per_query, cudaStream_t stream) {
    if (log_rows_per_query > 10) {
        return cudaErrorInvalidValue;
    }
    size_t block_y = size_t{1} << log_rows_per_query;
    size_t threads_x = std::max<size_t>(1, size_t{512} / block_y);
    auto [grid, block] = kernel_launch_params(query_stride, threads_x);
    block.y = block_y;
    size_t shared_stride = block.x * div_ceil(block.y, 2);
    size_t shmem_bytes = CELLS_OUT * shared_stride * sizeof(Fp);
    auto height = query_stride << log_rows_per_query;

    poseidon2_compressing_row_hashes_kernel<<<grid, block, shmem_bytes, stream>>>(
        out, matrix, width, height, query_stride, log_rows_per_query
    );
    return CHECK_KERNEL();
}

extern "C" int _poseidon2_compressing_row_hashes_ext(
    digest_t *out,
    const FpExt *matrix,
    size_t width,
    size_t query_stride,
    size_t log_rows_per_query, cudaStream_t stream) {
    if (log_rows_per_query > 10) {
        return cudaErrorInvalidValue;
    }
    size_t block_y = size_t{1} << log_rows_per_query;
    size_t threads_x = std::max<size_t>(1, size_t{512} / block_y);
    auto [grid, block] = kernel_launch_params(query_stride, threads_x);
    block.y = block_y;
    size_t shared_stride = block.x * div_ceil(block.y, 2);
    size_t shmem_bytes = CELLS_OUT * shared_stride * sizeof(Fp);
    auto height = query_stride << log_rows_per_query;

    poseidon2_compressing_row_hashes_ext_kernel<<<grid, block, shmem_bytes, stream>>>(
        out, matrix, width, height, query_stride, log_rows_per_query
    );
    return CHECK_KERNEL();
}

extern "C" int _poseidon2_strided_compress_layer(
    digest_t *output,
    const digest_t *prev_layer,
    size_t output_size,
    size_t stride, cudaStream_t stream) {
    auto [grid, block] = kernel_launch_params(output_size);
    poseidon2_strided_compress_layer_kernel<<<grid, block, 0, stream>>>(
        output, prev_layer, output_size, stride
    );
    return CHECK_KERNEL();
}

// NOTE[jpw]: adding this function in CUDA to ensure the compiler can optimize stride = 1 (not sure this would happen across FFI boundary).
// For 32 byte digest, adjacent memory read still keeps memory coalesced in a warp
extern "C" int _poseidon2_adjacent_compress_layer(
    digest_t *output,
    const digest_t *prev_layer,
    size_t output_size, cudaStream_t stream) {
    auto [grid, block] = kernel_launch_params(output_size);
    poseidon2_strided_compress_layer_kernel<<<grid, block, 0, stream>>>(output, prev_layer, output_size, 1);
    return CHECK_KERNEL();
}

extern "C" int _query_digest_layers(
    Fp *d_digest_matrix,
    const uint64_t *d_layers_ptr,
    uint64_t *d_indices,
    uint64_t num_query,
    uint64_t num_layer, cudaStream_t stream) {
    if (num_query == 0 || num_layer == 0) {
        return cudaSuccess;
    }
    if (num_query > UINT16_MAX) {
        return cudaErrorInvalidValue;
    }
    const size_t QUERY_DIGEST_THREADS = 128;
    const size_t DIGEST_WIDTH = CELLS_OUT;

    auto block = QUERY_DIGEST_THREADS;
    dim3 grid = dim3(div_ceil(num_layer * DIGEST_WIDTH, block), num_query);
    query_digest_layers<<<grid, block, 0, stream>>>(
        d_digest_matrix, d_layers_ptr, d_indices, num_query, num_layer
    );
    return CHECK_KERNEL();
}
