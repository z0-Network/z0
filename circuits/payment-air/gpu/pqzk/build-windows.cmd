@echo off
rem pa2-prover-cuda.exe for the desktop wallet (packaging/desktop/build.sh --pa2-cuda).
rem Needs Visual Studio 2022 with the x64 C++ tools, CUDA 13.x and Rust. Run it from a
rem copy of the repository on a Windows drive (nvcc cannot read UNC paths).
rem CUDA_ARCH lists the GPU generations (default 75,86,89,120). The C runtime is linked
rem statically, so the binary needs no Visual C++ redistributable. It is built with AVX2
rem (as pa2-prover-avx2); pa2-prover uses it only on such a CPU.
setlocal
set "vswhere=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
for /f "usebackq delims=" %%i in (`"%vswhere%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "vs=%%i"
if not defined vs (echo build-windows: Visual Studio with the x64 C++ tools is required & exit /b 1)
call "%vs%\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1
where nvcc >nul 2>nul || (echo build-windows: nvcc is not on PATH & exit /b 1)
cd /d "%~dp0" || exit /b 1
for %%i in ("%~dp0..\..\..\..") do set "src=%%~fi"
set "compat=%~dp0..\compat\msvc_compat.h"
set "compat=%compat:\=/%"
if not defined CUDA_ARCH set CUDA_ARCH=75,86,89,120
set "NVCC_APPEND_FLAGS=-std=c++20 --pre-include %compat% -Xcompiler /Zc:preprocessor"
set "RUSTFLAGS=-C target-feature=+crt-static -C target-feature=+avx2 --remap-path-prefix=%src%=/z0 --remap-path-prefix=%USERPROFILE%=/build"
set CARGO_INCREMENTAL=0
cargo build --release --locked --bin pa2-prover-cuda || exit /b 1
if defined CARGO_TARGET_DIR (set "out=%CARGO_TARGET_DIR%\release\pa2-prover-cuda.exe") else (set "out=%~dp0target\release\pa2-prover-cuda.exe")
echo %out%
