# GPU bench (Windows, local only)

Built on Windows from a copy of the sibling checkouts (nvcc cannot build from a UNC path; the
crate depends on this repo by relative path). Same setup as payment-air `gpu/README.md`: CUDA
13.2 + MSVC on Windows, the MSVC compat shim of `%USERPROFILE%\z0-gpu-bench\compat`, and the bench shares
`%USERPROFILE%\z0-gpu-bench\target` (the CUDA kernels of openvm-cuda-backend v2.1.0 are reused,
only stake-air and this crate compile: about 2 minutes, no extra GB on C:).

    set CUDA_ARCH=89
    set NVCC_APPEND_FLAGS=-std=c++20 --pre-include %USERPROFILE%/z0-gpu-bench/compat/msvc_compat.h -Xcompiler /Zc:preprocessor
    set CARGO_TARGET_DIR=%USERPROFILE%\z0-gpu-bench\target
    cargo build --release --offline
    set VPMM_VA_SIZE=34359738368
    stake-air-gpu.exe <attest|exit|create> <stake-air>/bench/fixtures/<attest|exit|create1|create2>.bin [repeats]

`BENCH_COLD=1` measures a fresh engine and proving-key upload per proof. Every proof is checked by
the GPU engine and by stake-air's PA-1 verifier on the CPU.
