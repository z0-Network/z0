//! `pa2-prover-cuda`, the CUDA build of `pa2-prover` (started by the CPU `pa2-prover` beside it) (payment-air DESIGN 17): same command line and output as the CPU
//! binary, proving with the stark-backend CUDA engine. Built against the z0 fork's
//! `openvm-cuda-common` with `zeroize-on-free`; `info` and `prove` run a probe first
//! (a buffer of 0xA5 freed and reallocated must read back as zeros) and report
//! `"zeroize_on_free": true` only if the feature is compiled in AND the probe passes; `prove`
//! refuses to run otherwise. Host copies of the traces are zeroed right after their upload.
//! `info` reports `"self_check": true` only if the device kernels give the pinned digest
//! (`openvm_cuda_backend::self_check`) and the CPU arithmetic of this build passes its own;
//! `serve` and `prove` do not use a GPU that fails it.
//!
//! ```text
//! pa2-prover prove --kind <pa2-v1|pa2-d2|pa2-v1-pqzk|pa2-d2-pqzk|pa2-d2n-pqzk|pa2-d2g-pqzk> --keys <dir> --manifest <hex> --cache <dir> --input <file> --out <file> [--cpu]
//! pa2-prover serve --kind <pa2-v1|pa2-d2|pa2-v1-pqzk|pa2-d2-pqzk|pa2-d2n-pqzk|pa2-d2g-pqzk> --keys <dir> --manifest <hex> --cache <dir> [--device auto|gpu|cpu] [--hold-key]
//! pa2-prover info
//! ```
//!
//! `--hold-key` keeps the CPU proving key between proofs; the GPU path always keeps its device key.

use std::cell::{Cell, RefCell};
use std::path::PathBuf;

// The CUDA engine of the build's configuration: upstream (suites PA2-D2 / PA2-V1) or, with
// feature `pqzk` (the fork's `zk` CUDA backend, see pqzk/), suite PA2-D2-PQZK.
#[cfg(not(feature = "pqzk"))]
use openvm_cuda_backend::BabyBearPoseidon2GpuEngine as GpuEngine;
#[cfg(feature = "pqzk")]
use openvm_cuda_backend::Pq128GpuEngine as GpuEngine;
use openvm_cuda_common::{
    copy::{MemCopyD2H, MemCopyH2D},
    d_buffer::DeviceBuffer,
    stream::GpuDeviceCtx,
};
use openvm_stark_backend::{p3_field::PrimeCharacteristicRing, StarkEngine};
use payment_air::{
    payment::{parse_transport_input, Shape},
    prover::Prover,
};

use payment_air::PARAMS_ID;

fn json_str(s: &str) -> String {
    serde_like(s)
}
fn serde_like(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// Zeroize-on-free at run time: freed device memory is zero when handed out again.
fn zeroize_probe() -> Result<bool, String> {
    let ctx = GpuDeviceCtx::for_current_device().map_err(|e| format!("CUDA device: {e:?}"))?;
    for len in [8usize << 20, 4096] {
        let secret = vec![0xA5u8; len];
        let buf = secret.to_device_on(&ctx).map_err(|e| format!("{e:?}"))?;
        let addr = buf.as_raw_ptr();
        drop(buf);
        let again = DeviceBuffer::<u8>::with_capacity_on(len, &ctx);
        let back = again.to_host_on(&ctx).map_err(|e| format!("{e:?}"))?;
        if again.as_raw_ptr() == addr && back.iter().any(|&b| b == 0xA5) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn zeroize_ok() -> Result<bool, String> {
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let probe = std::panic::catch_unwind(zeroize_probe);
    std::panic::set_hook(hook);
    let probe = probe.map_err(|_| "no usable CUDA device".to_string())?;
    Ok(cfg!(feature = "zeroize-on-free") && probe?)
}

/// The device kernels give the pinned digest on this GPU.
#[cfg(feature = "pqzk")]
fn gpu_self_check() -> Result<(), String> {
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let r = std::panic::catch_unwind(|| {
        let ctx = GpuDeviceCtx::for_current_device().map_err(|e| format!("CUDA device: {e:?}"))?;
        openvm_cuda_backend::self_check::self_check(&ctx)
    });
    std::panic::set_hook(hook);
    r.map_err(|_| "the GPU self-check panicked".to_string())?
}

#[cfg(not(feature = "pqzk"))]
fn gpu_self_check() -> Result<(), String> {
    Ok(())
}

/// Ready to prove on the GPU: freed memory is zeroed and the device kernels pass their check.
fn gpu_ok() -> Result<(), String> {
    if !zeroize_ok()? {
        return Err("this CUDA build does not zero freed device memory".to_string());
    }
    gpu_self_check()
}

#[cfg(feature = "pqzk")]
fn cpu_self_check() -> Result<(), String> {
    match payment_air::arith_self_check() {
        true => Ok(()),
        false => Err("this build's CPU arithmetic fails its self-check on this CPU".into()),
    }
}

#[cfg(not(feature = "pqzk"))]
fn cpu_self_check() -> Result<(), String> {
    Ok(())
}

fn arg(args: &[String], name: &str) -> Result<String, String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned().ok_or_else(|| format!("missing {name}"))
}

fn prover(args: &[String]) -> Result<Prover, String> {
    let kind = arg(args, "--kind")?;
    let mode = payment_air::suite::kind_mode(&kind).ok_or_else(|| {
        let kinds: Vec<&str> = payment_air::suite::KINDS.iter().map(|(k, _)| *k).collect();
        format!("unknown --kind {kind} (this build proves {})", kinds.join(", "))
    })?;
    Ok(Prover {
        keys: PathBuf::from(arg(args, "--keys")?),
        manifest_sha3_512: arg(args, "--manifest")?,
        mode,
        cache: PathBuf::from(arg(args, "--cache")?),
    })
}

/// Trace upload of the CUDA build: copy to the device, then zero the host copy.
fn gpu_upload(
    e: &GpuEngine,
    mut t: openvm_stark_backend::p3_matrix::dense::RowMajorMatrix<payment_air::F>,
) -> <<GpuEngine as StarkEngine>::PB as openvm_stark_backend::prover::ProverBackend>::Matrix {
    let d = openvm_cuda_backend::data_transporter::transport_matrix_h2d_row(&t, &e.device().device_ctx).expect("trace upload");
    t.values.iter_mut().for_each(|v| *v = PrimeCharacteristicRing::ZERO);
    d
}

#[link(name = "cudart")]
extern "C" {
    fn cudaMemGetInfo(free: *mut usize, total: *mut usize) -> i32;
}

/// Free and total memory of the current CUDA device in bytes (0 if the query fails).
fn gpu_memory() -> (u64, u64) {
    let (mut free, mut total) = (0usize, 0usize);
    // SAFETY: two valid out-pointers; the CUDA runtime is initialised by the zeroize probe.
    match unsafe { cudaMemGetInfo(&mut free, &mut total) } {
        0 => (free as u64, total as u64),
        _ => (0, 0),
    }
}

/// Stacked height of the suite keys of `mode`.
fn stacked_height(mode: payment_air::payment::KeyMode) -> usize {
    match mode {
        payment_air::payment::KeyMode::D2W => 19,
        _ => 20,
    }
}

fn gib(b: u64) -> String {
    format!("{:.1} GiB", b as f64 / (1u64 << 30) as f64)
}

/// `serve`: the wallet-owned session (stdin/stdout, `Prover::serve_with`).
///
/// `--device auto` (default): each proof runs on the GPU when the measured peak GPU memory of its
/// shape ([`payment_air::gpu_peak_bytes_for`]) fits this device (D2N keys: the memory free at
/// start), else on the CPU engine in this process (progress phase `cpu_fallback`). Any GPU
/// failure falls back to the CPU: no usable CUDA device, a failed zeroize probe or device
/// self-check at start (the server then reports `"backend":"cpu"`), and a
/// panic or an error once the GPU took over (device key, proof, self-check). A GPU proof refused
/// by the self-check turns the GPU off for the rest of the session. Every proof handed out has
/// passed the self-check with the pinned keys, whichever engine made it.
/// `--device gpu`: always the GPU; a failure is an error naming the memory the shape needs.
/// `--device cpu` (or the older `--cpu`): CPU engine only. The CUDA engine and the last shape's
/// device key stay resident between proofs; so does the CPU engine's key once used.
fn serve(args: &[String]) -> Result<(), String> {
    cpu_self_check()?;
    let p = prover(args)?;
    let (mut stdin, mut stdout) = (std::io::stdin().lock(), std::io::stdout().lock());
    let device = match args.iter().position(|a| a == "--device").and_then(|i| args.get(i + 1)) {
        Some(d) => d.clone(),
        None if args.iter().any(|a| a == "--cpu") => "cpu".into(),
        None => "auto".into(),
    };
    let hold_key = args.iter().any(|a| a == "--hold-key");
    let cpu_ready = |why: Option<&str>| {
        let why = why.map(|w| format!(",\"gpu_error\":{}", json_str(w))).unwrap_or_default();
        format!(
            "{{\"ready\":true,\"backend\":\"cpu\",\"device\":{}{why},\"zeroize_on_free\":false,\"params_id\":{}}}",
            json_str(&device),
            json_str(PARAMS_ID)
        )
    };
    if device == "cpu" {
        return p.serve_cpu(&cpu_ready(None), hold_key, &mut stdin, &mut stdout);
    }
    if device != "auto" && device != "gpu" {
        return Err(format!("unknown --device {device} (auto, gpu or cpu)"));
    }
    let auto = device == "auto";
    let started = gpu_ok().and_then(|()| {
        std::panic::catch_unwind(|| GpuEngine::new(payment_air::params_for(p.mode, stacked_height(p.mode))))
            .map_err(|_| "the CUDA engine could not start".to_string())
    });
    let engine = match started {
        Ok(e) => e,
        Err(e) if auto => return p.serve_cpu(&cpu_ready(Some(&e)), hold_key, &mut stdin, &mut stdout),
        Err(e) => return Err(format!("{e}; refusing to serve on the GPU")),
    };
    let (free, total) = gpu_memory();
    // D2N, D2G and D2W shapes are sized against the memory free at start (a display may share the
    // device); D2 keeps the device size it was measured against
    let budget = match p.mode {
        payment_air::payment::KeyMode::D2N => free,
        m if m.gkr() => free,
        _ => total,
    };
    let ready = format!(
        "{{\"ready\":true,\"backend\":\"cuda\",\"device\":{},\"gpu_total_bytes\":{total},\"gpu_free_bytes\":{free},\"zeroize_on_free\":true,\"params_id\":{}}}",
        json_str(&device),
        json_str(PARAMS_ID)
    );
    let (gpu_keep, cpu_keep) = (RefCell::new(None), RefCell::new(None));
    let gpu_on = Cell::new(true);
    // `gpu` always tries the GPU (a failure becomes a clear error); `auto` only when it fits and
    // the shape's key has the GPU engine's parameters
    let gpu_params_of = RefCell::new(std::collections::HashMap::new());
    let gpu_params = |shape: Shape| {
        *gpu_params_of
            .borrow_mut()
            .entry(shape)
            .or_insert_with(|| p.pinned_vk(shape).is_ok_and(|vk| vk.inner.params == *engine.params()))
    };
    let use_gpu =
        |shape| gpu_on.get() && (!auto || (payment_air::gpu_peak_bytes_for(p.mode, shape) <= budget && gpu_params(shape)));
    let prove = &mut |bytes: &[u8], ctx: &z0_relation::TransportContext, shape: Shape, progress: &mut dyn FnMut(payment_air::prover::Progress)| {
        let need = payment_air::gpu_peak_bytes_for(p.mode, shape);
        if use_gpu(shape) {
            let mut reached = "";
            let r = {
                let mut seen = |e: payment_air::prover::Progress| {
                    reached = e.phase;
                    progress(e)
                };
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    p.prove_with(&engine, &mut gpu_upload, bytes, ctx, &mut seen, &mut gpu_keep.borrow_mut())
                }))
            };
            // before `preprocessed` nothing ran on the GPU: input and key errors are the CPU's too
            let on_gpu = matches!(reached, "preprocessed" | "prove" | "verify");
            let failure = match r {
                Ok(Ok(proof)) => return Ok(proof),
                Ok(Err(e)) if !on_gpu => return Err(e),
                Ok(Err(e)) => e,
                Err(_) => "the GPU prover panicked".to_string(),
            };
            // the device key may be half-built: drop it, the next GPU proof reloads
            *gpu_keep.borrow_mut() = None;
            if reached == "verify" {
                gpu_on.set(false);
            }
            if !auto {
                return Err(format!(
                    "the GPU prover failed on shape {}x{} ({failure}; it needs about {} under {PARAMS_ID}, this GPU has {} for it); use --device auto or cpu",
                    shape.n_in, shape.n_out, gib(need), gib(budget)
                ));
            }
        }
        progress(payment_air::prover::Progress { phase: "cpu_fallback", elapsed_s: 0.0 });
        *gpu_keep.borrow_mut() = None;
        let proof = p.prove_with(&p.shape_engine(shape)?, &mut |_, t| t, bytes, ctx, &mut *progress, &mut cpu_keep.borrow_mut());
        if !hold_key {
            *cpu_keep.borrow_mut() = None;
        }
        proof
    };
    let warm = &mut |shape: Shape, progress: &mut dyn FnMut(payment_air::prover::Progress)| {
        if use_gpu(shape) {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                p.warm_with(&engine, &mut gpu_upload, shape, &mut *progress, &mut gpu_keep.borrow_mut())
            }));
            match r {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(e)) if !auto => return Err(e),
                Err(_) if !auto => return Err("the GPU prover panicked".to_string()),
                _ => *gpu_keep.borrow_mut() = None,
            }
        }
        p.warm_with(&p.shape_engine(shape)?, &mut |_, t| t, shape, progress, &mut cpu_keep.borrow_mut())
    };
    p.serve_with(&ready, &mut stdin, &mut stdout, prove, warm)
}

/// `oom-test --kind .. --keys .. --manifest .. --cache .. --input <file> [--reserve-mib <n>]
/// [--scan-mib <n>]`: the
/// unwinding path of `serve --device auto`. The proof must run out of GPU memory: `--reserve-mib`
/// holds a ballast of that many MiB on the device while proving (under the fork's memory manager
/// `VPMM_VA_SIZE` is the address space per chunk, not a limit, so it alone does not force it): the
/// panic is caught as the server does, then every chunk of device memory the pool still
/// hands out is read back and must be all zeros (device buffers holding witness data were zeroed
/// when they were freed during unwinding, zeroize-on-free). Prints one JSON line.
fn oom_test(args: &[String]) -> Result<(), String> {
    let p = prover(args)?;
    gpu_ok()?;
    let input_path = PathBuf::from(arg(args, "--input")?);
    let mut input = std::fs::read(&input_path).map_err(|e| format!("{}: {e}", input_path.display()))?;
    let fields = parse_transport_input(&input).ok_or("the input is not a supported payment input")?;
    let (ctx, shape) = (fields.context.clone(), fields.shape());
    drop(fields);
    let engine = GpuEngine::new(p.pinned_vk(shape)?.inner.params);
    let reserve_mib: usize = match arg(args, "--reserve-mib") {
        Ok(v) => v.parse().map_err(|_| "--reserve-mib: a number of MiB")?,
        Err(_) => 0,
    };
    let ballast = if reserve_mib > 0 {
        let dctx = GpuDeviceCtx::for_current_device().map_err(|e| format!("CUDA device: {e:?}"))?;
        // in 256 MiB pieces: one allocation may not exceed a VPMM address-space chunk
        let mut b = Vec::new();
        for k in 0..reserve_mib.div_ceil(256) {
            let len = (reserve_mib - 256 * k).min(256) << 20;
            b.push(
                std::panic::catch_unwind(|| DeviceBuffer::<u8>::with_capacity_on(len, &dctx))
                    .map_err(|_| format!("could not reserve {reserve_mib} MiB of device memory"))?,
            );
        }
        Some((b, dctx))
    } else {
        None
    };
    let mut keep = None;
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        p.prove_with(&engine, &mut gpu_upload, &input, &ctx, &mut |_| {}, &mut keep)
    }));
    if let Some((b, dctx)) = ballast {
        drop(b);
        drop(dctx);
    }
    let outcome = match &r {
        Ok(Ok(_)) => "proved",
        Ok(Err(_)) => "error",
        Err(_) => "panicked",
    };
    drop(keep);
    drop(r);
    input.iter_mut().for_each(|b| *b = 0);
    let dctx = GpuDeviceCtx::for_current_device().map_err(|e| format!("CUDA device: {e:?}"))?;
    let chunk = 32usize << 20;
    let (mut scanned, mut nonzero) = (0u64, 0u64);
    let mut held = Vec::new();
    let mut read_error = None;
    // At most `--scan-mib` (default 8192): under WDDM the pool keeps handing out host-backed
    // memory past the device's size until host memory runs out.
    let scan_limit: u64 = match arg(args, "--scan-mib") {
        Ok(v) => v.parse::<u64>().map_err(|_| "--scan-mib: a number of MiB")? << 20,
        Err(_) => 8u64 << 30,
    };
    while scanned < scan_limit {
        let Ok(buf) = std::panic::catch_unwind(|| DeviceBuffer::<u8>::with_capacity_on(chunk, &dctx)) else { break };
        let back = match buf.to_host_on(&dctx) {
            Ok(b) => b,
            Err(e) => {
                read_error = Some(format!("{e:?}"));
                held.push(buf);
                break;
            }
        };
        nonzero += back.iter().filter(|&&b| b != 0).count() as u64;
        scanned += chunk as u64;
        held.push(buf);
    }
    // not freed: the process exits next, and freeing host-backed chunks past a failed read-back
    // fails in the pool (a panic in a destructor, then an abort)
    std::mem::forget(held);
    // The scan ends at the first allocation or read-back that fails (under WDDM the pool hands
    // out more than the device's memory, backed by host memory, until a copy fails).
    let end = match read_error {
        Some(e) => format!("read-back failed: {e}"),
        None if scanned >= scan_limit => "scan limit".to_string(),
        None => "allocation failed".to_string(),
    };
    println!(
        "{{\"oom_test\":\"{outcome}\",\"scanned_bytes\":{scanned},\"nonzero_bytes\":{nonzero},\"scan_end\":{}}}",
        json_str(&end)
    );
    if scanned == 0 {
        return Err("no device memory could be allocated after the unwind".into());
    }
    if nonzero != 0 {
        return Err(format!("{nonzero} non-zero bytes in device memory handed out after the unwind"));
    }
    Ok(())
}

fn binding(args: &[String]) -> Result<(), String> {
    let kind = arg(args, "--kind")?;
    let mode = payment_air::suite::kind_mode(&kind).ok_or_else(|| format!("unknown --kind {kind}"))?;
    let hex = arg(args, "--public-key")?;
    let nib = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let pk: Vec<u8> = (hex.len() % 2 == 0)
        .then(|| hex.as_bytes().chunks(2).map(|p| Some(nib(p[0])? << 4 | nib(p[1])?)).collect::<Option<Vec<u8>>>())
        .flatten()
        .ok_or("--public-key is not hex")?;
    let b = payment_air::prover::owner_binding(mode, &pk)?;
    println!("{{\"binding\":\"{}\"}}", b.iter().map(|x| format!("{x:02x}")).collect::<String>());
    Ok(())
}

/// `same --kind .. --keys .. --manifest .. --cache .. --input <file> [--seed <n>]` (build feature
/// `seeded` only, never shipped): proves the input on the GPU and on the CPU with the same seeded
/// ZK randomness and salts, both self-checked, and prints whether the proof bytes are identical.
#[cfg(feature = "seeded")]
fn same(args: &[String]) -> Result<(), String> {
    use openvm_stark_backend::zk::protocol::test_hooks::set_mask_seed;
    let p = prover(args)?;
    let input_path = PathBuf::from(arg(args, "--input")?);
    let input = std::fs::read(&input_path).map_err(|e| format!("{}: {e}", input_path.display()))?;
    let fields = parse_transport_input(&input).ok_or("the input is not a supported payment input")?;
    let (ctx, shape) = (fields.context.clone(), fields.shape());
    drop(fields);
    let seed: u64 = arg(args, "--seed").ok().and_then(|s| s.parse().ok()).unwrap_or(7);
    let engine = GpuEngine::new(p.pinned_vk(shape)?.inner.params);
    let cpu_engine = p.shape_engine(shape)?;
    let (mut gk, mut ck) = (None, None);
    let mut times = vec![];
    let mut run = |gpu: bool| -> Result<Vec<u8>, String> {
        set_mask_seed(Some(seed));
        let t = std::time::Instant::now();
        let r = if gpu {
            p.prove_with(&engine, &mut gpu_upload, &input, &ctx, &mut |_| {}, &mut gk)
        } else {
            p.prove_with(&cpu_engine, &mut |_, t| t, &input, &ctx, &mut |_| {}, &mut ck)
        };
        times.push(t.elapsed().as_secs_f64());
        r
    };
    let g = run(true)?;
    let c = run(false)?;
    let g2 = run(true)?;
    set_mask_seed(None);
    let digest = |b: &[u8]| payment_air::suite::sha3_hex(b)[..16].to_string();
    println!(
        "{{\"same\":{},\"gpu_repeat_same\":{},\"bytes\":{},\"gpu\":\"{}\",\"cpu\":\"{}\",\"seconds\":[{:.2},{:.2},{:.2}]}}",
        g == c,
        g == g2,
        g.len(),
        digest(&g),
        digest(&c),
        times[0],
        times[1],
        times[2]
    );
    if g != c {
        return Err("GPU and CPU proofs differ under the same seed".into());
    }
    Ok(())
}

fn prove(args: &[String]) -> Result<(), String> {
    let p = prover(args)?;
    let input_path = PathBuf::from(arg(args, "--input")?);
    let out = PathBuf::from(arg(args, "--out")?);
    let mut input = std::fs::read(&input_path).map_err(|e| format!("{}: {e}", input_path.display()))?;
    let result = (|| {
        let fields = parse_transport_input(&input).ok_or("the input is not a supported payment input")?;
        let (ctx, shape) = (fields.context.clone(), fields.shape());
        drop(fields);
        println!("{{\"phase\":\"start\",\"elapsed_s\":0,\"shape\":\"{}x{}\",\"backend\":\"cuda\"}}", shape.n_in, shape.n_out);
        let mut progress = |e: payment_air::prover::Progress| println!("{{\"phase\":{},\"elapsed_s\":{:.3}}}", json_str(e.phase), e.elapsed_s);
        cpu_self_check()?;
        let proof = if args.iter().any(|a| a == "--cpu") {
            p.prove(&input, &ctx, &mut progress)?
        } else {
            gpu_ok().map_err(|e| format!("{e}; refusing to prove"))?;
            let engine = GpuEngine::new(p.pinned_vk(shape)?.inner.params);
            p.prove_on(
                &engine,
                &mut gpu_upload,
                &input,
                &ctx,
                &mut progress,
            )?
        };
        let tmp = out.with_extension("tmp");
        std::fs::write(&tmp, &proof).map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &out).map_err(|e| format!("{}: {e}", out.display()))
    })();
    input.iter_mut().for_each(|b| *b = 0);
    result
}

fn main() {
    // VPMM_VA_SIZE is read when the CUDA memory manager initialises (a static constructor); its
    // default fits WDDM on Windows.
    let args: Vec<String> = std::env::args().collect();
    // PROVE_TRACE=1: span timings of the prover on stderr (no witness data)
    if std::env::var("PROVE_TRACE").as_deref() == Ok("1") {
        use tracing_subscriber::fmt::format::FmtSpan;
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new("info"))
            .with_span_events(FmtSpan::CLOSE)
            .with_writer(std::io::stderr)
            .init();
    }
    let r = match args.get(1).map(String::as_str) {
        Some("prove") => prove(&args),
        Some("serve") => serve(&args),
        Some("oom-test") => oom_test(&args),
        Some("binding") => binding(&args),
        #[cfg(feature = "seeded")]
        Some("same") => same(&args),
        Some("info") => zeroize_ok().map(|z| {
            let checked = z && gpu_self_check().is_ok() && cpu_self_check().is_ok();
            println!(
                "{{\"name\":\"pa2-prover\",\"version\":{},\"backend\":\"cuda\",\"zeroize_on_free\":{z},\"self_check\":{checked},\"params_id\":{}}}",
                json_str(env!("CARGO_PKG_VERSION")),
                json_str(PARAMS_ID)
            )
        }),
        _ => Err("usage: pa2-prover prove --kind <pa2-v1|pa2-d2|pa2-v1-pqzk|pa2-d2-pqzk|pa2-d2n-pqzk|pa2-d2g-pqzk> --keys <dir> --manifest <hex> --cache <dir> --input <file> --out <file> [--cpu] | pa2-prover serve --kind <k> --keys <dir> --manifest <hex> --cache <dir> [--device auto|gpu|cpu] | pa2-prover binding --kind <k> --public-key <hex> | pa2-prover info".into()),
    };
    if let Err(e) = r {
        println!("{{\"error\":{}}}", json_str(&e));
        std::process::exit(1);
    }
}
