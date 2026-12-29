//! Stake proofs of stake suite `SA2-V1` through the stake-air prover `sa2-prover` (stake-air
//! DESIGN 9; the stake counterpart of the `pa2-prover` payment backend in `prover.rs`).
//!
//! The wallet builds and checks the private prover transport (bond creation, bond
//! exit, attestation + claim, session-key registration). With an sa2 configuration it writes the
//! transport to a fresh directory readable only by the user, runs
//! `sa2-prover prove --keys <dir> --manifest <pin> --cache <dir> --input <file> --out <file>
//! [--duty <hex>]` (optionally under `nice`), reads JSON progress lines, and reads the proof. The
//! input file holds the staker's witness (bond opening, stake secret k, keys, paths); it is
//! overwritten with zeros and removed when proving ends, fails or is cancelled. The prover
//! verifies its proof against the suite's pinned key before writing it.
//!
//! A registration's transport does not carry its duty (the ledger derives it), so the caller
//! passes `session_key_duty_id(q)`; `None` proves the checkpoint duty (and bonds).
//!
//! Cost (stake-air DESIGN 6, CPU, 20 threads): about 15-25 s per proof and 3-4.5 GB of RAM, plus
//! one key generation per program on first use (30-70 s), cached. Keys shipped in the key
//! package (`<keys>/cache`) seed the cache, and `sa2-prover-avx2` beside the prover is used on
//! CPUs with AVX2 when it proves the same parameters.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::prover::ProveProgress;
use crate::WalletError;

/// Expected duration of one sa2 proof on the CPU, for progress estimates.
pub const SA2_EXPECTED_PROVE_SECS: u64 = 30;

/// The stake-air prover (`sa2-prover`) and the stake suite it proves for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sa2Config {
    /// `sa2-prover` executable.
    pub exe: PathBuf,
    /// Suite id (network.json `stake_suites[].suite`).
    pub suite: u16,
    /// The suite's key directory (`manifest.txt` + verifying keys), as pinned by the node.
    pub keys: PathBuf,
    /// SHA3-512 of `manifest.txt` (must equal the node's pin; [`check_stake_suite`]).
    pub manifest_sha3_512: String,
    /// Proving-key cache (generated on first use of a program, checked against the manifest).
    pub cache: PathBuf,
    /// Run under `nice -n <value>` (unix). `None`: normal priority.
    #[serde(default)]
    pub nice: Option<i32>,
    /// Directory for the temporary input/output (default: the system temp directory).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_dir: Option<PathBuf>,
}

impl Sa2Config {
    /// The prover, keys and manifest exist and the configuration is well formed.
    pub fn check(&self) -> Result<(), WalletError> {
        if !self.exe.is_file() {
            return Err(WalletError::Format(format!("sa2-prover not found: {}", self.exe.display())));
        }
        if !self.keys.join("manifest.txt").is_file() {
            return Err(WalletError::Format(format!(
                "the stake key package is missing: no manifest.txt in {} (extract the whole wallet archive again, or set the stake keys in Settings)",
                self.keys.display()
            )));
        }
        if self.suite < 2 {
            return Err(WalletError::Format(format!("bad stake suite id {}", self.suite)));
        }
        let d = self.manifest_sha3_512.trim();
        if d.len() != 128 || !d.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(WalletError::Format("manifest_sha3_512 must be 128 hex characters".into()));
        }
        Ok(())
    }
}

/// What `sa2-prover info` reports about its build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sa2Info {
    pub backend: String,
    pub params_id: String,
    pub kind: String,
    /// The build reads its input from stdin (`--input -`).
    pub stdin: bool,
}

/// Run `sa2-prover info`; only a CPU build is accepted (a GPU build would have to zero freed
/// device memory first, as for pa2-prover).
pub fn prover_info(c: &Sa2Config) -> Result<Sa2Info, WalletError> {
    let out = crate::prover::command(&c.exe)
        .arg("info")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| WalletError::Format(format!("cannot start sa2-prover {}: {e}", c.exe.display())))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let v: Value = text
        .lines()
        .rev()
        .find_map(|l| serde_json::from_str(l).ok())
        .ok_or_else(|| WalletError::Format("sa2-prover info: no JSON answer".into()))?;
    if let Some(e) = v.get("error").and_then(Value::as_str) {
        return Err(WalletError::Format(format!("sa2-prover info: {e}")));
    }
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let info = Sa2Info { backend: s("backend"), params_id: s("params_id"), kind: s("kind"), stdin: v.get("stdin").and_then(Value::as_bool) == Some(true) };
    if info.backend != "cpu" {
        return Err(WalletError::Format(format!("sa2-prover reports backend `{}`; only the CPU build is supported", info.backend)));
    }
    Ok(info)
}

/// The stake suite kinds an `sa2-prover` can prove: `sa2-v1` (upstream, NOT zero-knowledge) and
/// `sa2-pqzk` (zero-knowledge). Which one a given executable proves is its `info` `kind`.
pub const SA2_KINDS: [&str; 2] = ["sa2-v1", "sa2-pqzk"];

/// Compare the sa2 configuration with the node's stake suites (`getstakesuites`): the suite must
/// exist with the kind the `sa2-prover` build proves (`sa2-v1` or `sa2-pqzk`), the same manifest
/// digest and parameter set, and accept the next block.
pub fn check_stake_suite(c: &Sa2Config, rpc: &mut dyn crate::NodeRpc) -> Result<(), WalletError> {
    c.check()?;
    let v = rpc.call("getstakesuites", serde_json::json!({}))?;
    let suites = v.get("suites").and_then(Value::as_array).ok_or_else(|| WalletError::Format("getstakesuites: bad answer".into()))?;
    let s = suites
        .iter()
        .find(|s| s.get("suite").and_then(Value::as_u64) == Some(c.suite as u64))
        .ok_or_else(|| WalletError::Format(format!("the node has no stake suite {}", c.suite)))?;
    let node_kind = s.get("kind").and_then(Value::as_str).unwrap_or_default();
    if !SA2_KINDS.contains(&node_kind) {
        return Err(WalletError::Format(format!("stake suite {} is of kind `{node_kind}` on the node, not an sa2 kind", c.suite)));
    }
    if s.get("manifest_sha3_512").and_then(Value::as_str) != Some(c.manifest_sha3_512.trim().to_ascii_lowercase().as_str()) {
        return Err(WalletError::Format(format!("stake suite {}: the node pins another key manifest than this wallet", c.suite)));
    }
    if s.get("active_next").and_then(Value::as_bool) != Some(true) {
        return Err(WalletError::Format(format!("stake suite {} is not active for the next block", c.suite)));
    }
    let want = s.get("params_id").and_then(Value::as_str).unwrap_or_default();
    let info = prover_info(c)?;
    // an older sa2-prover reports no kind: it is the upstream build
    let prover_kind = if info.kind.is_empty() { "sa2-v1" } else { info.kind.as_str() };
    if prover_kind != node_kind {
        return Err(WalletError::Format(format!("sa2-prover proves stake kind {prover_kind} but stake suite {} is {node_kind}", c.suite)));
    }
    if info.params_id != want {
        return Err(WalletError::Format(format!("sa2-prover proves params {} but stake suite {} uses {want}", info.params_id, c.suite)));
    }
    Ok(())
}

/// The fastest build beside the configured prover ([`crate::prover::fast_twins`]) that proves
/// the same kind and parameters and takes its input the same way, else the configured one.
fn fast_exe(c: &Sa2Config, base: &Sa2Info) -> PathBuf {
    crate::prover::fast_twins(&c.exe)
        .into_iter()
        .find(|t| prover_info(&Sa2Config { exe: t.clone(), ..c.clone() }).is_ok_and(|i| i == *base))
        .unwrap_or_else(|| c.exe.clone())
}

/// Prove a checked stake `transport` with `sa2-prover`; `duty` for a session-key
/// registration (`session_key_duty_id(q)`), `None` otherwise. Returns the encoded proof.
pub fn prove_sa2(
    c: &Sa2Config,
    transport: &[u8],
    duty: Option<&[u8; 32]>,
    progress: &mut dyn FnMut(&ProveProgress),
    cancel: &AtomicBool,
) -> Result<Vec<u8>, WalletError> {
    c.check()?;
    let info = prover_info(c)?;
    crate::prover::seed_cache(&c.keys.join("cache"), &c.cache);
    let exe = fast_exe(c, &info);
    let base = c.work_dir.clone().unwrap_or_else(std::env::temp_dir);
    let work = WorkDir::create(&base)?;
    let input_path = work.0.join("input.bin");
    let out_path = work.0.join("proof.bin");
    if !info.stdin {
        write_private_file(&input_path, transport)?;
    }
    let mut args: Vec<std::ffi::OsString> = vec![
        "prove".into(),
        "--keys".into(),
        c.keys.clone().into(),
        "--manifest".into(),
        c.manifest_sha3_512.trim().into(),
        "--cache".into(),
        c.cache.clone().into(),
        "--input".into(),
        if info.stdin { "-".into() } else { input_path.into() },
        "--out".into(),
        out_path.clone().into(),
    ];
    if let Some(d) = duty {
        args.push("--duty".into());
        args.push(hex::encode(d).into());
    }
    let mut cmd = match c.nice {
        Some(n) if cfg!(unix) => {
            let mut x = crate::prover::command("nice");
            x.arg("-n").arg(n.to_string()).arg(&exe);
            x
        }
        _ => crate::prover::command(&exe),
    };
    cmd.args(&args).stdin(if info.stdin { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped());
    let started = Instant::now();
    let mut child = cmd.spawn().map_err(|e| WalletError::Format(format!("cannot start sa2-prover {}: {e}", exe.display())))?;
    let (tx, rx) = mpsc::channel::<String>();
    for stream in [child.stdout.take().map(|s| Box::new(s) as Box<dyn std::io::Read + Send>), child.stderr.take().map(|s| Box::new(s) as Box<dyn std::io::Read + Send>)]
        .into_iter()
        .flatten()
    {
        let tx = tx.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(stream).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
    }
    drop(tx);
    if let Some(mut stdin) = child.stdin.take() {
        // On its own thread: a prover may print before it reads. One that stopped early says why
        // on its output.
        let input = Zeroizing::new(transport.to_vec());
        std::thread::spawn(move || {
            let _ = stdin.write_all(&input);
        });
    }
    let (mut last_line, mut error) = (String::new(), None::<String>);
    let take = |line: String, last_line: &mut String, error: &mut Option<String>| {
        if let Ok(v) = serde_json::from_str::<Value>(&line) {
            if let Some(e) = v.get("error").and_then(Value::as_str) {
                *error = Some(e.to_string());
            }
            if let Some(ph) = v.get("phase").and_then(Value::as_str) {
                *last_line = format!("sa2-prover: {ph}");
            }
        }
    };
    let status = loop {
        while let Ok(line) = rx.try_recv() {
            take(line, &mut last_line, &mut error);
        }
        if cancel.load(Ordering::Relaxed) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(WalletError::Format("proving cancelled".into()));
        }
        match child.try_wait()? {
            Some(status) => break status,
            None => {
                let elapsed = started.elapsed();
                let estimate = (elapsed.as_secs_f64() / SA2_EXPECTED_PROVE_SECS as f64).min(0.99);
                progress(&ProveProgress { elapsed, estimate, last_line: last_line.clone() });
                std::thread::sleep(Duration::from_millis(250));
            }
        }
    };
    while let Ok(line) = rx.recv_timeout(Duration::from_millis(200)) {
        take(line, &mut last_line, &mut error);
    }
    if !status.success() {
        return Err(WalletError::Format(format!("sa2-prover failed ({status}): {}", error.unwrap_or(last_line))));
    }
    std::fs::read(&out_path).map_err(|e| WalletError::Format(format!("sa2-prover finished but the proof is missing: {e}")))
}

/// Temporary private directory; the input is overwritten with zeros and the directory removed on
/// drop.
struct WorkDir(PathBuf);

impl WorkDir {
    fn create(base: &Path) -> Result<Self, WalletError> {
        let mut tag = [0u8; 8];
        getrandom::fill(&mut tag).map_err(|_| WalletError::Keys("operating system entropy unavailable".into()))?;
        let dir = base.join(format!("z0-wallet-sa2-{}-{}", std::process::id(), hex::encode(tag)));
        let mut b = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let input = self.0.join("input.bin");
        if let Ok(meta) = std::fs::metadata(&input) {
            if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&input) {
                let zeros = vec![0u8; 1 << 16];
                let mut left = meta.len();
                while left > 0 {
                    let n = left.min(zeros.len() as u64) as usize;
                    if f.write_all(&zeros[..n]).is_err() {
                        break;
                    }
                    left -= n as u64;
                }
                let _ = f.sync_all();
            }
        }
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), WalletError> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Suites(Value);
    impl crate::NodeRpc for Suites {
        fn call(&mut self, method: &str, _: Value) -> Result<Value, WalletError> {
            assert_eq!(method, "getstakesuites");
            Ok(self.0.clone())
        }
    }

    /// A fake `sa2-prover` script: `info` answers like the real one; `prove` writes
    /// "<duty or none>:<input>" as the proof, so the arguments and the input path are checked.
    #[cfg(unix)]
    #[test]
    fn runs_the_prover_and_checks_the_node_suite() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("z0-wallet-sa2-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("keys")).unwrap();
        std::fs::write(d.join("keys/manifest.txt"), "attest x vk\n").unwrap();
        let exe = d.join("sa2-prover");
        std::fs::write(
            &exe,
            "#!/bin/sh\nif [ \"$1\" = info ]; then echo '{\"backend\":\"cpu\",\"params_id\":\"upstream-100bit-ls20\",\"kind\":\"sa2-v1\"}'; exit 0; fi\n\
             in=\"\"; out=\"\"; duty=none\nwhile [ $# -gt 0 ]; do case \"$1\" in --input) in=\"$2\";; --out) out=\"$2\";; --duty) duty=\"$2\";; esac; shift; done\n\
             echo '{\"phase\":\"prove\",\"elapsed_s\":0}'; { printf '%s:' \"$duty\"; cat \"$in\"; } > \"$out\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        let pin = "ab".repeat(64);
        let c = Sa2Config { exe, suite: 2, keys: d.join("keys"), manifest_sha3_512: pin.clone(), cache: d.join("cache"), nice: None, work_dir: Some(d.clone()) };
        let no = AtomicBool::new(false);
        assert_eq!(prove_sa2(&c, b"T", None, &mut |_| {}, &no).unwrap(), b"none:T");
        let duty = [0x11u8; 32];
        assert_eq!(prove_sa2(&c, b"R", Some(&duty), &mut |_| {}, &no).unwrap(), format!("{}:R", hex::encode(duty)).into_bytes());
        // a build that takes stdin gets no input file
        let script = std::fs::read_to_string(&c.exe).unwrap().replace("\"kind\":\"sa2-v1\"", "\"kind\":\"sa2-v1\",\"stdin\":true");
        std::fs::write(&c.exe, script.replace("cat \"$in\"", "printf '%s' \"$in\"; cat")).unwrap();
        assert_eq!(prove_sa2(&c, b"T", None, &mut |_| {}, &no).unwrap(), b"none:-T");
        // the private work directories are gone
        assert_eq!(std::fs::read_dir(&d).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with("z0-wallet-sa2-")).count(), 0);
        let node = |kind: &str, digest: &str, active: bool| {
            Suites(serde_json::json!({"suites": [{"suite": 2, "kind": kind, "manifest_sha3_512": digest, "params_id": "upstream-100bit-ls20", "active_next": active}]}))
        };
        check_stake_suite(&c, &mut node("sa2-v1", &pin, true)).unwrap();
        assert!(check_stake_suite(&c, &mut node("sa2-v1", &"cd".repeat(64), true)).unwrap_err().to_string().contains("manifest"));
        assert!(check_stake_suite(&c, &mut node("sa2-v1", &pin, false)).unwrap_err().to_string().contains("not active"));
        assert!(check_stake_suite(&c, &mut node("other", &pin, true)).unwrap_err().to_string().contains("kind"));
        // an upstream prover against a zero-knowledge suite: refused on the kind
        assert!(check_stake_suite(&c, &mut node("sa2-pqzk", &pin, true)).unwrap_err().to_string().contains("sa2-pqzk"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// More output than a pipe holds before the input is read, and an input larger than a pipe
    /// that is never read: neither blocks the wallet.
    #[cfg(unix)]
    #[test]
    fn a_prover_that_prints_before_it_reads_does_not_block() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("z0-wallet-sa2-pipe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("keys")).unwrap();
        std::fs::write(d.join("keys/manifest.txt"), "attest x vk\n").unwrap();
        let exe = d.join("sa2-prover");
        let script = |body: &str| {
            let text = format!(
                "#!/bin/sh\nif [ \"$1\" = info ]; then echo '{{\"backend\":\"cpu\",\"params_id\":\"p\",\"kind\":\"sa2-v1\",\"stdin\":true}}'; exit 0; fi\n\
                 out=\"\"; while [ $# -gt 0 ]; do case \"$1\" in --out) out=\"$2\";; esac; shift; done\n{body}\n"
            );
            std::fs::write(&exe, text).unwrap();
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        let c = Sa2Config { exe: exe.clone(), suite: 2, keys: d.join("keys"), manifest_sha3_512: "ab".repeat(64), cache: d.join("cache"), nice: None, work_dir: Some(d.clone()) };
        let input: Vec<u8> = (0..300_000u32).map(|i| i as u8).collect();
        script("i=0; while [ $i -lt 4000 ]; do echo '{\"phase\":\"prove\",\"elapsed_s\":0,\"pad\":\"0123456789012345678901234567890123456789\"}'; i=$((i+1)); done; cat > \"$out\"");
        assert!(prove_sa2(&c, &input, None, &mut |_| {}, &AtomicBool::new(false)).unwrap() == input);
        script("exec sleep 60");
        let cancel = std::sync::Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            stop.store(true, Ordering::Relaxed);
        });
        let started = Instant::now();
        assert!(prove_sa2(&c, &input, None, &mut |_| {}, &cancel).unwrap_err().to_string().contains("cancelled"));
        assert!(started.elapsed() < Duration::from_secs(30));
        t.join().unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn shipped_keys_and_the_avx2_twin() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("z0-wallet-sa2-twin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("keys/cache")).unwrap();
        std::fs::write(d.join("keys/manifest.txt"), "attest x vk
").unwrap();
        std::fs::write(d.join("keys/cache/pk2_attest.bin"), "pk").unwrap();
        std::fs::write(d.join("keys/cache/pk2_attest.sha3"), "sum").unwrap();
        let script = |name: &str, params: &str| {
            let exe = d.join(name);
            std::fs::write(
                &exe,
                format!(
                    "#!/bin/sh
if [ \"$1\" = info ]; then echo '{{\"backend\":\"cpu\",\"params_id\":\"{params}\",\"kind\":\"sa2-pqzk\"}}'; exit 0; fi
                     out=\"\"; while [ $# -gt 0 ]; do case \"$1\" in --out) out=\"$2\";; esac; shift; done
printf {name} > \"$out\"
"
                ),
            )
            .unwrap();
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
            exe
        };
        let exe = script("sa2-prover", "p1");
        let c = Sa2Config { exe, suite: 2, keys: d.join("keys"), manifest_sha3_512: "ab".repeat(64), cache: d.join("cache"), nice: None, work_dir: Some(d.clone()) };
        let no = AtomicBool::new(false);
        assert_eq!(prove_sa2(&c, b"T", None, &mut |_| {}, &no).unwrap(), b"sa2-prover");
        assert_eq!(std::fs::read(d.join("cache/pk2_attest.bin")).unwrap(), b"pk");
        // a twin with other parameters is never used
        script("sa2-prover-avx2", "p2");
        assert_eq!(prove_sa2(&c, b"T", None, &mut |_| {}, &no).unwrap(), b"sa2-prover");
        script("sa2-prover-avx2", "p1");
        let want: &[u8] = if crate::prover::fast_twin(&c.exe).is_some() { b"sa2-prover-avx2" } else { b"sa2-prover" };
        assert_eq!(prove_sa2(&c, b"T", None, &mut |_| {}, &no).unwrap(), want);
        let _ = std::fs::remove_dir_all(&d);
    }
}
