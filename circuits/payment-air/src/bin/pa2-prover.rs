//! `pa2-prover`: the wallet's payment-air prover process (DESIGN section 17).
//!
//! ```text
//! pa2-prover prove --kind <pa2-v1|pa2-d2|pa2-v1-pqzk|pa2-d2-pqzk> --keys <dir> --manifest <sha3-512 hex> --cache <dir>
//!                  --input <file> --out <file>
//! pa2-prover serve --kind <pa2-v1|pa2-d2|pa2-v1-pqzk|pa2-d2-pqzk> --keys <dir> --manifest <sha3-512 hex> --cache <dir> [--device auto|cpu]
//! pa2-prover binding --kind <pa2-v1|pa2-d2|pa2-v1-pqzk|pa2-d2-pqzk> --public-key <hex>
//! pa2-prover info
//! ```
//!
//! `serve` is the session mode the wallet starts and owns: requests on stdin, answers on stdout
//! (`Prover::serve`; no network port). The manifest pin is checked before the ready line, the
//! last shape's loaded key stays in memory between proofs, and the server exits when the wallet
//! closes its stdin. A request `warm <n>x<m>` (e.g. `warm 1x2`) loads that shape's key ahead of
//! the first proof and answers `{"warm":"1x2"}`.
//!
//! `prove` reads the private prover input (`encode_private_transport_input` bytes; it carries the
//! ledger context the payment is proven against), proves it with the CPU engine, verifies the
//! proof against the pinned key of its shape, and writes the encoded proof to `--out`. Progress
//! goes to stdout as one JSON object per line (`{"phase": .., "elapsed_s": ..}`, no secrets);
//! the last line is `{"phase":"done", ...}` or `{"error": ..}` (exit status 1). The input file
//! belongs to the caller, which zeroes and removes it.
//!
//! `binding` prints `{"binding":"<hex>"}`: the 64-byte owner key binding the suite kind proves
//! for an ML-DSA-87 public key (`pa2-v1`: SHA3-512 of the key; `pa2-d2`: the d2 binding). A
//! wallet puts it into its version 3 capability. Public data in, public data out; no keys
//! directory is needed.
//!
//! `info` prints the build (`backend`, `zeroize_on_free`, `params_id`) as one JSON line; a GPU
//! build reports `"backend":"cuda"` and must report `"zeroize_on_free":true` (DESIGN 17.3).
//!
//! On a CPU with AVX2, builds beside it take over (the release ships them all; each is
//! optional): `pa2-prover-cuda` gets `serve` and `info` when its own `info` reports a usable
//! device that zeroes freed memory (`--device gpu`: always, and it refuses clearly when it cannot
//! prove); `pa2-prover-avx512` (built for x86-64-v4) on a CPU with AVX-512, else
//! `pa2-prover-avx2`, the same program with that field arithmetic, gets everything else when its
//! `info` passes. All of them make the same proofs. The other builds are made with AVX2, so
//! without it this build proves.
//!
//! Every CPU build checks its packed arithmetic against a fixed digest before `prove`, `serve`
//! and `info`, and refuses with an error when it differs.

use std::path::PathBuf;

#[cfg(all(target_os = "linux", feature = "jemalloc"))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use payment_air::{
    payment::parse_transport_input,
    prover::Prover,
};

pub use payment_air::PARAMS_ID;

fn arg(args: &[String], name: &str) -> Result<String, String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned().ok_or_else(|| format!("missing {name}"))
}

fn json_str(s: &str) -> String {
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

fn kind(args: &[String]) -> Result<payment_air::payment::KeyMode, String> {
    let kind = arg(args, "--kind")?;
    payment_air::suite::kind_mode(&kind).ok_or_else(|| {
        let kinds: Vec<&str> = payment_air::suite::KINDS.iter().map(|(k, _)| *k).collect();
        format!("unknown --kind {kind} (this build proves {})", kinds.join(", "))
    })
}

fn binding(args: &[String]) -> Result<(), String> {
    let mode = kind(args)?;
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

fn prover(args: &[String]) -> Result<Prover, String> {
    let mode = kind(args)?;
    let p = Prover {
        keys: PathBuf::from(arg(args, "--keys")?),
        manifest_sha3_512: arg(args, "--manifest")?,
        mode,
        cache: PathBuf::from(arg(args, "--cache")?),
    };
    Ok(p)
}

fn serve(args: &[String]) -> Result<(), String> {
    let p = prover(args)?;
    // this build has no GPU engine: `--device auto` and `cpu` serve on the CPU, `gpu` is refused
    match args.iter().position(|a| a == "--device").and_then(|i| args.get(i + 1)).map(String::as_str) {
        None | Some("auto") | Some("cpu") => {}
        Some("gpu") => return Err("this pa2-prover is the CPU build; --device gpu needs the CUDA build".into()),
        Some(d) => return Err(format!("unknown --device {d} (auto, gpu or cpu)")),
    }
    let ready = format!("{{\"ready\":true,\"backend\":\"cpu\",\"device\":\"cpu\",\"zeroize_on_free\":false,\"params_id\":{}}}", json_str(PARAMS_ID));
    let hold_key = args.iter().any(|a| a == "--hold-key");
    p.serve_cpu(&ready, hold_key, &mut std::io::stdin().lock(), &mut std::io::stdout().lock())
}

fn prove(args: &[String]) -> Result<(), String> {
    let p = prover(args)?;
    let input_path = PathBuf::from(arg(args, "--input")?);
    let out = PathBuf::from(arg(args, "--out")?);
    let input = zeroize_on_drop(std::fs::read(&input_path).map_err(|e| format!("{}: {e}", input_path.display()))?);
    let fields = parse_transport_input(&input.0).ok_or("the input is not a supported payment input")?;
    let ctx = fields.context.clone();
    let shape = fields.shape();
    drop(fields);
    println!("{{\"phase\":\"start\",\"elapsed_s\":0,\"shape\":\"{}x{}\"}}", shape.n_in, shape.n_out);
    let proof = p.prove(&input.0, &ctx, &mut |e| println!("{{\"phase\":{},\"elapsed_s\":{:.3}}}", json_str(e.phase), e.elapsed_s))?;
    let tmp = out.with_extension("tmp");
    std::fs::write(&tmp, &proof).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &out).map_err(|e| format!("{}: {e}", out.display()))?;
    Ok(())
}

struct Zeroed(Vec<u8>);
impl Drop for Zeroed {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(|b| *b = 0);
    }
}
fn zeroize_on_drop(v: Vec<u8>) -> Zeroed {
    Zeroed(v)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    builds::route(&args);
    #[cfg(feature = "pqzk")]
    if matches!(args.get(1).map(String::as_str), Some("prove" | "serve" | "info")) && !payment_air::arith_self_check() {
        println!("{{\"error\":{}}}", json_str("this build fails its arithmetic self-check on this CPU"));
        std::process::exit(1);
    }
    let r = match args.get(1).map(String::as_str) {
        Some("prove") => prove(&args),
        Some("serve") => serve(&args),
        Some("binding") => binding(&args),
        Some("info") => {
            println!(
                "{{\"name\":\"pa2-prover\",\"version\":{},\"backend\":\"cpu\",\"zeroize_on_free\":false,\"params_id\":{}}}",
                json_str(env!("CARGO_PKG_VERSION")),
                json_str(PARAMS_ID)
            );
            Ok(())
        }
        _ => Err("usage: pa2-prover prove --kind <pa2-v1|pa2-d2|pa2-v1-pqzk|pa2-d2-pqzk> --keys <dir> --manifest <hex> --cache <dir> --input <file> --out <file> | pa2-prover serve --kind <k> --keys <dir> --manifest <hex> --cache <dir> [--device auto|cpu] [--hold-key] | pa2-prover binding --kind <k> --public-key <hex> | pa2-prover info".into()),
    };
    if let Err(e) = r {
        println!("{{\"error\":{}}}", json_str(&e));
        std::process::exit(1);
    }
}

mod builds {
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    fn beside(name: &str) -> Option<PathBuf> {
        let me = std::env::current_exe().ok()?;
        let p = me.with_file_name(format!("{name}{}", std::env::consts::EXE_SUFFIX));
        p.is_file().then_some(p)
    }

    fn command(exe: &Path) -> Command {
        let mut cmd = Command::new(exe);
        cmd.env(ROUTED, "1");
        // the CUDA memory manager reserves 8 TB of device address space by default, which WDDM
        // refuses (Windows, and Linux under WSL2 where the GPU is behind /dev/dxg)
        let wddm = cfg!(windows) || (cfg!(target_os = "linux") && Path::new("/dev/dxg").exists());
        if wddm && std::env::var_os("VPMM_VA_SIZE").is_none() {
            cmd.env("VPMM_VA_SIZE", (32u64 << 30).to_string());
        }
        cmd
    }

    /// The `info` line of the CUDA build, if it reports a usable device that zeroes freed memory,
    /// passes its GPU and CPU self-checks and proves this build's parameters.
    fn usable(exe: &Path) -> Option<String> {
        let out = command(exe).arg("info").stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
        let line = String::from_utf8_lossy(&out.stdout).trim().to_string();
        (out.status.success() && cuda_line_ok(&line)).then_some(line)
    }

    pub(super) fn cuda_line_ok(line: &str) -> bool {
        ["\"backend\":\"cuda\"", "\"zeroize_on_free\":true", "\"self_check\":true"].iter().all(|k| line.contains(k))
            && line.contains(&format!("\"params_id\":{}", super::json_str(super::PARAMS_ID)))
    }

    /// True if the CPU build `exe` passes its self-check here and proves this build's parameters.
    fn same_cpu_build(exe: &Path) -> bool {
        let Ok(out) = command(exe).arg("info").stdin(Stdio::null()).stderr(Stdio::null()).output() else { return false };
        let line = String::from_utf8_lossy(&out.stdout);
        out.status.success()
            && line.contains("\"backend\":\"cpu\"")
            && line.contains(&format!("\"params_id\":{}", super::json_str(super::PARAMS_ID)))
    }

    #[cfg(target_arch = "x86_64")]
    fn avx2() -> bool {
        std::arch::is_x86_feature_detected!("avx2")
    }

    #[cfg(not(target_arch = "x86_64"))]
    fn avx2() -> bool {
        false
    }

    /// The x86-64-v4 level the AVX-512 build is made for.
    #[cfg(target_arch = "x86_64")]
    fn avx512() -> bool {
        use std::arch::is_x86_feature_detected as has;
        has!("avx512f") && has!("avx512bw") && has!("avx512cd") && has!("avx512dq") && has!("avx512vl")
            && has!("avx2") && has!("fma") && has!("bmi1") && has!("bmi2") && has!("lzcnt") && has!("movbe") && has!("f16c")
    }

    #[cfg(not(target_arch = "x86_64"))]
    fn avx512() -> bool {
        false
    }

    /// Hand the command to a faster build beside this one when it can run here; returns only if
    /// this build proves.
    pub fn route(args: &[String]) {
        // a build started by another one proves itself
        if std::env::var_os(ROUTED).is_some() || !avx2() {
            return;
        }
        quiet_errors();
        cuda(args);
        let faster = [
            ("pa2-prover-avx512", avx512() && !cfg!(target_feature = "avx512f")),
            ("pa2-prover-avx2", !cfg!(target_feature = "avx2")),
        ];
        for (name, _) in faster.into_iter().filter(|&(_, f)| f) {
            if let Some(exe) = beside(name).filter(|e| same_cpu_build(e)) {
                run(command(&exe).args(&args[1..]), name);
            }
        }
    }

    const ROUTED: &str = "Z0_PA2_ROUTED";

    /// Hand `serve` and `info` to the CUDA build when it can prove here; returns only if not.
    fn cuda(args: &[String]) {
        let device = args.iter().position(|a| a == "--device").and_then(|i| args.get(i + 1)).map(String::as_str);
        let serve = match args.get(1).map(String::as_str) {
            Some("serve") => true,
            Some("info") => false,
            _ => return,
        };
        if !matches!(device, None | Some("auto") | Some("gpu")) {
            return;
        }
        let Some(exe) = beside("pa2-prover-cuda") else { return };
        if device != Some("gpu") {
            match usable(&exe) {
                Some(line) if !serve => {
                    println!("{line}");
                    std::process::exit(0);
                }
                Some(_) => {}
                None => return,
            }
        }
        run(command(&exe).args(&args[1..]), "pa2-prover-cuda");
    }

    #[cfg(unix)]
    fn run(cmd: &mut Command, name: &str) {
        use std::os::unix::process::CommandExt;
        let e = cmd.exec();
        eprintln!("pa2-prover: cannot start {name} ({e}); proving here");
    }

    #[cfg(windows)]
    fn run(cmd: &mut Command, name: &str) {
        if let Err(e) = win::kill_children_with_me() {
            eprintln!("pa2-prover: {e}");
        }
        match cmd.status() {
            Ok(s) => std::process::exit(s.code().unwrap_or(1)),
            Err(e) => eprintln!("pa2-prover: cannot start {name} ({e}); proving here"),
        }
    }

    #[cfg(unix)]
    fn quiet_errors() {}

    /// No system dialog for a missing DLL or a crash of the CUDA build (children inherit the mode).
    #[cfg(windows)]
    fn quiet_errors() {
        // SAFETY: sets a process flag only
        unsafe { win::SetErrorMode(0x0001 | 0x0002 | 0x8000) };
    }

    #[cfg(windows)]
    mod win {
        use std::ffi::c_void;
        use std::ptr::{null, null_mut};

        #[repr(C)]
        #[derive(Default)]
        struct Basic {
            per_process_user_time_limit: i64,
            per_job_user_time_limit: i64,
            limit_flags: u32,
            minimum_working_set_size: usize,
            maximum_working_set_size: usize,
            active_process_limit: u32,
            affinity: usize,
            priority_class: u32,
            scheduling_class: u32,
        }

        #[repr(C)]
        #[derive(Default)]
        struct Extended {
            basic: Basic,
            io_counters: [u64; 6],
            process_memory_limit: usize,
            job_memory_limit: usize,
            peak_process_memory_used: usize,
            peak_job_memory_used: usize,
        }

        #[link(name = "kernel32")]
        extern "system" {
            fn CreateJobObjectW(attributes: *mut c_void, name: *const u16) -> *mut c_void;
            fn SetInformationJobObject(job: *mut c_void, class: i32, info: *mut c_void, len: u32) -> i32;
            fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
            fn GetCurrentProcess() -> *mut c_void;
            pub fn SetErrorMode(mode: u32) -> u32;
        }

        /// Put this process, and so the CUDA build it starts, in a job that ends both when this
        /// process ends: a wallet that kills its prover also stops the proof on the GPU. The job
        /// handle stays open until exit.
        pub fn kill_children_with_me() -> Result<(), &'static str> {
            // SAFETY: Win32 calls with a laid-out, initialised structure; the handle is checked
            unsafe {
                let job = CreateJobObjectW(null_mut(), null());
                if job.is_null() {
                    return Err("no job object");
                }
                let mut info = Extended::default();
                info.basic.limit_flags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                let len = std::mem::size_of::<Extended>() as u32;
                if SetInformationJobObject(job, 9, &mut info as *mut Extended as *mut c_void, len) == 0 {
                    return Err("job object limits refused");
                }
                if AssignProcessToJobObject(job, GetCurrentProcess()) == 0 {
                    return Err("job object assignment refused");
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_cuda_build_gets_the_witness_only_when_checked() {
        let line = |z: bool, c: Option<bool>, p: &str| {
            let c = c.map(|c| format!(",\"self_check\":{c}")).unwrap_or_default();
            format!("{{\"name\":\"pa2-prover\",\"backend\":\"cuda\",\"zeroize_on_free\":{z}{c},\"params_id\":{}}}", super::json_str(p))
        };
        let ok = |l: String| super::builds::cuda_line_ok(&l);
        assert!(ok(line(true, Some(true), super::PARAMS_ID)));
        assert!(!ok(line(true, Some(false), super::PARAMS_ID)), "failed device self-check");
        assert!(!ok(line(true, None, super::PARAMS_ID)), "a build without the self-check");
        assert!(!ok(line(false, Some(true), super::PARAMS_ID)), "no zeroize-on-free");
        assert!(!ok(line(true, Some(true), "other-params")), "other parameters");
        assert!(!ok(line(true, Some(true), super::PARAMS_ID).replace("cuda", "cpu")));
    }
}
