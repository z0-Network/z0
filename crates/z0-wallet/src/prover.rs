//! Running the external OpenVM prover (`z0-openvm-prover`, pipeline/prover).
//!
//! The wallet does not link OpenVM: it writes the private prover input to a fresh directory
//! readable only by the user, runs
//! `z0-openvm-prover <openvm.toml> <guest.vmexe> <input.json> <log_stacked_height>
//! <segment_max_memory> <out_dir>` (optionally under `nice`), reports progress from the prover's
//! log, and reads `<out_dir>/app.proof`. The input file holds the spend witness (note opening,
//! nullifier secret, signature); it is overwritten with zeros and removed when proving ends,
//! fails or is cancelled.
//!
//! Cost: a 1-input payment takes about 20 minutes and 4.3 GB of RAM on a 20-core machine (one
//! proof at a time). The prover and the guest must be the operator's reviewed build: the node
//! accepts only proofs of the pinned program (docs/payments.md).
//!
//! Alternatively ([`Pa2Config`], `ProverConfig::pa2`), the payment-air prover `pa2-prover` (a
//! payment suite >= 2, payment-air DESIGN 17), run as `pa2-prover serve`: one server per wallet
//! process, started in the background when the wallet starts ([`warm_pa2_server`]) or on the
//! first proof, and fed over its stdin/stdout pipes (the raw
//! input bytes go through the pipe, never to disk; JSON progress lines; a proof self-checked
//! against the suite's pinned keys). The server keeps the loaded proving key, so later proofs of
//! the same shape skip loading it. [`check_suite`] compares the wallet's key manifest with the
//! node's before proving.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use zeroize::Zeroizing;

use crate::WalletError;

/// Expected duration of one 1-input proof (dev machine), for progress estimates.
pub const EXPECTED_PROVE_SECS: u64 = 20 * 60;

fn default_log_stacked_height() -> u32 {
    20
}

fn default_segment_max_memory() -> u64 {
    1 << 30
}

fn default_nice() -> Option<i32> {
    Some(10)
}

/// Where the prover and the pinned guest live (settings; `z0-wallet send --prover ...`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProverConfig {
    /// `z0-openvm-prover` executable.
    #[serde(default)]
    pub prover: PathBuf,
    /// The guest's `openvm.toml`.
    #[serde(default)]
    pub openvm_toml: PathBuf,
    /// The pinned guest program (`z0-openvm-payment-guest.vmexe`).
    #[serde(default)]
    pub vmexe: PathBuf,
    #[serde(default = "default_log_stacked_height")]
    pub log_stacked_height: u32,
    #[serde(default = "default_segment_max_memory")]
    pub segment_max_memory: u64,
    /// Run under `nice -n <value>` (unix). `None`: normal priority.
    #[serde(default = "default_nice")]
    pub nice: Option<i32>,
    /// Directory for the temporary input/output (default: the system temp directory).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_dir: Option<PathBuf>,
    /// Where the payment-air prover runs (`pa2-prover serve --device`): `auto` (absent: the GPU
    /// when the shape fits its memory, else the CPU), `gpu` or `cpu`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// Use the payment-air prover for this payment suite instead of the OpenVM prover. Absent
    /// (older settings files): the OpenVM prover, suite 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pa2: Option<Pa2Config>,
    /// Bytes of memory the payment-air prover may use. Absent: what the system reports
    /// available when a payment is planned (Linux), else no limit. A payment or merge whose
    /// shape needs more is made in steps with smaller shapes ([`ProverConfig::max_inputs`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_limit: Option<u64>,
    /// Threads of the payment-air prover (`RAYON_NUM_THREADS`); `None`: all cores. Set for
    /// proofs made side by side, never saved.
    #[serde(skip)]
    pub threads: Option<usize>,
}

/// The payment-air prover (`pa2-prover`) and the suite it proves for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pa2Config {
    /// `pa2-prover` executable.
    pub exe: PathBuf,
    /// Suite id (network.json `payment_suites[].suite`).
    pub suite: u16,
    /// The suite kind as the node names it: `pa2-v1` (today's notes), `pa2-d2`, or a later
    /// payment-air kind such as `pa2-d2-pqzk`. It is passed to `pa2-prover serve --kind` and
    /// compared with the node's suite; the wallet has no list of its own.
    pub kind: String,
    /// The suite's key directory (`manifest.txt` + verifying keys), as pinned by the node.
    pub keys: PathBuf,
    /// SHA3-512 of `manifest.txt` (must equal the node's pin; [`check_suite`]).
    pub manifest_sha3_512: String,
    /// Proving-key cache (generated on first use of a shape, checked against the manifest).
    pub cache: PathBuf,
}

impl Default for ProverConfig {
    /// Not configured (empty paths), default proving parameters.
    fn default() -> Self {
        Self::new(PathBuf::new(), PathBuf::new(), PathBuf::new())
    }
}

impl ProverConfig {
    pub fn new(prover: PathBuf, openvm_toml: PathBuf, vmexe: PathBuf) -> Self {
        Self {
            prover,
            openvm_toml,
            vmexe,
            log_stacked_height: default_log_stacked_height(),
            segment_max_memory: default_segment_max_memory(),
            nice: default_nice(),
            work_dir: None,
            device: None,
            pa2: None,
            memory_limit: None,
            threads: None,
        }
    }

    /// The payment-air prover for `pa2` (the OpenVM paths stay empty).
    pub fn pa2(pa2: Pa2Config) -> Self {
        Self { pa2: Some(pa2), ..Self::default() }
    }

    /// All three paths set (does not touch the file system), or a payment-air prover.
    pub fn is_configured(&self) -> bool {
        if let Some(p) = &self.pa2 {
            return !p.exe.as_os_str().is_empty() && !p.keys.as_os_str().is_empty();
        }
        !self.prover.as_os_str().is_empty() && !self.openvm_toml.as_os_str().is_empty() && !self.vmexe.as_os_str().is_empty()
    }

    /// The most input notes one proof of this prover may spend: the largest pinned input count
    /// whose proof fits the memory limit ([`PA2_PEAK_BYTES`]). Always at least 1.
    pub fn max_inputs(&self) -> usize {
        match (&self.pa2, self.memory_budget()) {
            (Some(_), Some(limit)) => inputs_within(limit),
            _ => crate::send::MAX_MULTI_INPUTS,
        }
    }

    /// Bytes the payment-air prover plans with: the configured limit, else what the system can
    /// give it ([`system_memory`]). `None`: not known (no limit).
    pub fn memory_budget(&self) -> Option<u64> {
        self.memory_limit.or_else(system_memory)
    }

    /// Inputs per proof for a payment that must spend several notes, or for a merge: up to
    /// `wanted`, within [`Self::max_inputs`]. When the measured memory fits only one input it is
    /// still [`TIGHT_INPUTS`] (slow, possibly in swap, rather than no way to pay); only a
    /// configured limit can hold it at 1 ([`Self::merge_blocked`]).
    pub fn several_inputs(&self, wanted: usize) -> usize {
        let cap = self.max_inputs();
        let cap = if cap >= 2 || self.memory_limit.is_some() { cap } else { TIGHT_INPUTS };
        wanted.min(cap).max(1)
    }

    /// Why notes cannot be combined: a configured memory limit below the smallest merge.
    pub fn merge_blocked(&self) -> Option<String> {
        let limit = self.memory_limit.filter(|_| self.pa2.is_some())?;
        (inputs_within(limit) < 2).then(|| {
            format!(
                "the prover memory limit of {} allows one note per payment, and combining notes needs about {}; raise the limit (Settings, --prover-memory-gib) to pay from several notes",
                gib(limit),
                gib(peak_bytes(2))
            )
        })
    }

    /// A warning when proofs of `inputs` notes need more memory than the budget: they still
    /// run, slower, and the system may swap.
    pub fn memory_warning(&self, inputs: usize) -> Option<String> {
        let budget = self.memory_budget().filter(|_| self.pa2.is_some())?;
        let peak = peak_bytes(inputs);
        (budget < peak).then(|| format!("each proof of {inputs} notes needs about {} and this computer has about {} free, so it may be slow and use swap", gib(peak), gib(budget)))
    }

    /// `e`, a failed proof of `inputs` notes, with the likely cause when memory was short.
    pub fn explain_failure(&self, e: WalletError, inputs: usize) -> WalletError {
        if self.memory_warning(inputs).is_none() || matches!(&e, WalletError::Format(m) if m == "cancelled") {
            return e;
        }
        WalletError::Format(format!(
            "{e}. The prover probably ran out of memory: a proof of {inputs} notes needs about {}. Close other programs or add swap, then try again",
            gib(peak_bytes(inputs))
        ))
    }

    /// The payment shapes (inputs, outputs) this prover can prove: those its key package pins,
    /// or for the OpenVM prover every shape the wallet builds.
    pub fn shapes(&self) -> Vec<(usize, usize)> {
        match &self.pa2 {
            Some(p) => key_shapes(&p.keys).unwrap_or_default(),
            None => crate::send::INPUT_SHAPES.iter().map(|&i| (i, crate::send::OUTPUTS)).chain(crate::send::BATCH_SHAPES).collect(),
        }
    }

    /// The payment suite this configuration proves for.
    pub fn proof_suite(&self) -> u16 {
        self.pa2.as_ref().map_or(z0_ledger::DEFAULT_PROOF_SUITE, |p| p.suite)
    }

    /// The three files exist (OpenVM), or the payment-air prover, keys and manifest do.
    pub fn check(&self) -> Result<(), WalletError> {
        if let Some(p) = &self.pa2 {
            if !p.exe.is_file() {
                return Err(WalletError::Format(format!("pa2-prover not found: {}", p.exe.display())));
            }
            if !p.keys.join("manifest.txt").is_file() {
                return Err(WalletError::Format(format!(
                    "the payment key package is missing: no manifest.txt in {} (extract the whole wallet archive again, or set the payment keys in Settings)",
                    p.keys.display()
                )));
            }
            if !is_pa2_kind(&p.kind) || p.suite < 2 {
                return Err(WalletError::Format(format!("bad payment-air suite {} ({})", p.suite, p.kind)));
            }
            if !matches!(self.device.as_deref(), None | Some("auto" | "gpu" | "cpu")) {
                return Err(WalletError::Format("prover device must be auto, gpu or cpu".into()));
            }
            let d = p.manifest_sha3_512.trim();
            if d.len() != 128 || !d.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(WalletError::Format("manifest_sha3_512 must be 128 hex characters".into()));
            }
            return Ok(());
        }
        if !self.is_configured() {
            return Err(WalletError::Format("the prover is not configured (prover, openvm.toml and vmexe paths)".into()));
        }
        for (what, p) in [("prover", &self.prover), ("openvm.toml", &self.openvm_toml), ("vmexe", &self.vmexe)] {
            if !p.is_file() {
                return Err(WalletError::Format(format!("{what} not found: {}", p.display())));
            }
        }
        Ok(())
    }
}

/// Peak memory in bytes of the CPU payment-air prover (`pa2-prover`, mainnet suite) for a
/// payment of n inputs (n -> 2): the largest peak measured at 4, 8 and 16 threads (key load,
/// proof and self-check) plus about a tenth.
pub const PA2_PEAK_BYTES: [(usize, u64); 6] = [
    (1, 800 << 20),
    (2, 1_250 << 20),
    (3, 1_300 << 20),
    (4, 1_350 << 20),
    (6, 2_250 << 20),
    (8, 2_400 << 20),
];

/// The largest input count whose proof fits in `limit` bytes; 1 when none does (a payment
/// always has at least one input, and the prover reports a failure itself).
pub fn inputs_within(limit: u64) -> usize {
    PA2_PEAK_BYTES.iter().filter(|(_, peak)| *peak <= limit).map(|(n, _)| *n).max().unwrap_or(1)
}

/// Inputs of a merge or payment when the memory fits only one: 3 needs barely more than 2.
pub const TIGHT_INPUTS: usize = 3;

/// The peak of a proof of `inputs` notes (the next pinned shape up).
pub fn peak_bytes(inputs: usize) -> u64 {
    PA2_PEAK_BYTES.iter().find(|(n, _)| *n >= inputs).unwrap_or(&PA2_PEAK_BYTES[PA2_PEAK_BYTES.len() - 1]).1
}

fn gib(bytes: u64) -> String {
    format!("{:.1} GB", bytes as f64 / f64::from(1u32 << 30))
}

/// Memory the system can give a new process now (Linux `MemAvailable`); `None` elsewhere.
pub fn available_memory() -> Option<u64> {
    meminfo_field(&std::fs::read_to_string("/proc/meminfo").ok()?, "MemAvailable")
}

/// Memory a proof can count on (Linux): what is available now, but at least half the
/// installed memory, which the system frees by paging out idle programs. Steadier than
/// `MemAvailable` alone, which drops while a browser or the wallet's own prover server holds
/// memory for a moment. `None` elsewhere.
pub fn system_memory() -> Option<u64> {
    memory_from_meminfo(&std::fs::read_to_string("/proc/meminfo").ok()?)
}

/// [`system_memory`] from the text of `/proc/meminfo`.
pub fn memory_from_meminfo(info: &str) -> Option<u64> {
    let available = meminfo_field(info, "MemAvailable");
    let half = meminfo_field(info, "MemTotal").map(|t| t / 2);
    available.max(half)
}

fn meminfo_field(info: &str, key: &str) -> Option<u64> {
    let kb: u64 = info.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))?.trim().strip_suffix("kB")?.trim().parse().ok()?;
    kb.checked_mul(1024)
}

/// A progress report while the prover runs.
#[derive(Clone, Debug, PartialEq)]
pub struct ProveProgress {
    pub elapsed: Duration,
    /// Rough fraction 0..1 from the elapsed time against [`EXPECTED_PROVE_SECS`] (capped at 0.99).
    pub estimate: f64,
    /// The prover's last log line (no secrets: it logs timings and segment counts).
    pub last_line: String,
}

/// A finished proof.
#[derive(Debug)]
pub struct ProofOutput {
    pub proof: Vec<u8>,
    pub elapsed: Duration,
    /// The payment suite the proof is for (1 = OpenVM).
    pub proof_suite: u16,
}

/// A child process with no console window of its own (the desktop wallet on Windows).
#[cfg_attr(not(windows), allow(unused_mut))]
pub fn command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut c = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    c
}

/// The owner key binding a payment-air suite kind proves for an ML-DSA-87 public key
/// (`<exe> binding --kind <kind> --public-key <hex>`, which prints `{"binding":"<128 hex>"}`).
/// A wallet for a note version 3 chain with a `pa2-d2...` suite puts it in its capability
/// ([`crate::CapabilityForm::V3`]); the key is public, nothing secret is passed.
pub fn owner_binding(exe: &Path, kind: &str, public_key: &[u8]) -> Result<[u8; 64], WalletError> {
    if !is_pa2_kind(kind) {
        return Err(WalletError::Format(format!("bad payment-air suite kind {kind}")));
    }
    let out = output_within(command(exe).args(["binding", "--kind", kind, "--public-key", &hex::encode(public_key)]), SHORT_CALL)
        .map_err(|e| WalletError::Format(format!("{}: {e}", exe.display())))?;
    if !out.status.success() {
        return Err(WalletError::Format(format!("{} binding: {}", exe.display(), String::from_utf8_lossy(&out.stderr).trim())));
    }
    serde_json::from_slice::<serde_json::Value>(&out.stdout)
        .ok()
        .and_then(|v| v.get("binding").and_then(|b| b.as_str()).and_then(|h| hex::decode(h).ok()))
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| WalletError::Format(format!("{} binding: expected {{\"binding\": 64-byte hex}}", exe.display())))
}

/// The payment-air prover of this machine: `Z0_PA2_PROVER`, else `pa2-prover` beside the
/// running executable (the release layout), else in a directory of `PATH`. Relative and empty
/// `PATH` entries and the working directory are skipped: they point wherever the wallet was
/// started, such as a download folder, and the prover is handed the wallet's secrets.
pub fn find_pa2_prover() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("Z0_PA2_PROVER") {
        return Some(PathBuf::from(p));
    }
    let name = format!("pa2-prover{}", std::env::consts::EXE_SUFFIX);
    let beside = std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join(&name)));
    let path = std::env::var_os("PATH").unwrap_or_default();
    let cwd = std::env::current_dir().ok();
    beside.into_iter().chain(path_candidates(&path, cwd.as_deref(), &name)).find(|p| p.is_file())
}

fn path_candidates(path: &std::ffi::OsStr, cwd: Option<&Path>, name: &str) -> Vec<PathBuf> {
    let real = |d: &Path| d.canonicalize().unwrap_or_else(|_| d.to_path_buf());
    let cwd = cwd.map(real);
    std::env::split_paths(path).filter(|d| d.is_absolute() && cwd.as_ref() != Some(&real(d))).map(|d| d.join(name)).collect()
}

#[cfg(test)]
mod lookup_tests {
    use super::*;

    #[test]
    fn the_prover_is_never_taken_from_the_working_directory_or_a_relative_path_entry() {
        let cwd = std::env::temp_dir().join(format!("z0-prover-lookup-{}", std::process::id()));
        std::fs::create_dir_all(&cwd).unwrap();
        let bin = std::env::temp_dir().join("z0-prover-lookup-bin");
        let path = std::env::join_paths([Path::new("."), Path::new(""), Path::new("downloads"), cwd.as_path(), bin.as_path()]).unwrap();
        assert_eq!(path_candidates(&path, Some(&cwd), "pa2-prover"), [bin.join("pa2-prover")]);
        assert_eq!(path_candidates(&path, None, "pa2-prover"), [cwd.join("pa2-prover"), bin.join("pa2-prover")]);
        std::fs::remove_dir_all(&cwd).ok();
    }
}

/// The payment shapes (inputs, outputs) the key package in `keys` pins: one manifest line per
/// shape, `<n_in> <n_out> <digest> <file>`; other lines are skipped.
pub fn key_shapes(keys: &Path) -> Result<Vec<(usize, usize)>, WalletError> {
    let path = keys.join("manifest.txt");
    let text = std::fs::read_to_string(&path).map_err(|e| WalletError::Format(format!("{}: {e}", path.display())))?;
    Ok(text
        .lines()
        .filter_map(|l| match l.split_whitespace().collect::<Vec<_>>().as_slice() {
            [i, o, d, _] if d.len() == 128 => Some((i.parse().ok()?, o.parse().ok()?)),
            _ => None,
        })
        .collect())
}

/// SHA3-512 of the key package's `manifest.txt`: the digest the node pins for its suite.
pub fn key_manifest_digest(keys: &Path) -> Result<String, WalletError> {
    use sha3::{Digest, Sha3_512};
    let path = keys.join("manifest.txt");
    let bytes = std::fs::read(&path).map_err(|e| WalletError::Format(format!("{}: {e}", path.display())))?;
    Ok(hex::encode(Sha3_512::digest(&bytes)))
}

/// A payment-air suite kind: `pa2-` and a name of lower-case letters, digits and dashes. Which
/// kinds exist is the node's business ([`check_suite`]) and the prover's (`serve --kind`).
pub fn is_pa2_kind(kind: &str) -> bool {
    kind.strip_prefix("pa2-").is_some_and(|rest| !rest.is_empty() && rest.len() <= 32 && rest.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
}

/// The payment-air options an operator may leave to the node (`z0-wallet-rpc --pa2-*`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pa2Options {
    /// `pa2-prover` executable.
    pub exe: PathBuf,
    /// The suite's key directory.
    pub keys: PathBuf,
    /// Proving-key cache (default: `pa2-cache` next to the key directory).
    pub cache: Option<PathBuf>,
    /// Suite id; `None`: the suite the node pins for the key directory's manifest, else the
    /// newest payment-air suite the node accepts in the next block.
    pub suite: Option<u16>,
    /// Suite kind; `None`: the node's kind for that suite.
    pub kind: Option<String>,
    /// Key manifest digest; `None`: the node's pin for that suite (`pa2-prover` then checks the
    /// key directory against it). Give it to pin the keys independently of the node.
    pub manifest_sha3_512: Option<String>,
}

impl Pa2Options {
    /// Whether [`Self::resolve`] has to ask the node.
    pub fn needs_node(&self) -> bool {
        self.suite.is_none() || self.kind.is_none() || self.manifest_sha3_512.is_none()
    }

    /// Fill what is not set from the node's `getpaymentsuites`. What is set stays as given, and
    /// [`check_suite`] compares it with the node before every proof.
    pub fn resolve(&self, rpc: &mut dyn crate::NodeRpc) -> Result<Pa2Config, WalletError> {
        let cache = self.cache.clone().unwrap_or_else(|| self.keys.parent().unwrap_or(&self.keys).join("pa2-cache"));
        if let (Some(suite), Some(kind), Some(m)) = (self.suite, &self.kind, &self.manifest_sha3_512) {
            return Ok(Pa2Config { exe: self.exe.clone(), suite, kind: kind.clone(), keys: self.keys.clone(), manifest_sha3_512: m.clone(), cache });
        }
        let v = rpc.call("getpaymentsuites", serde_json::json!({}))?;
        let suites = v.get("suites").and_then(|s| s.as_array()).ok_or_else(|| WalletError::Format("getpaymentsuites: bad answer".into()))?;
        let id = |s: &serde_json::Value| s.get("suite").and_then(|x| x.as_u64());
        let kind_of = |s: &serde_json::Value| s.get("kind").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let s = match self.suite {
            Some(n) => suites.iter().find(|s| id(s) == Some(u64::from(n))).ok_or_else(|| WalletError::Format(format!("the node has no payment suite {n}")))?,
            None => {
                let own = match &self.manifest_sha3_512 {
                    Some(m) => Some(m.trim().to_ascii_lowercase()),
                    None => key_manifest_digest(&self.keys).ok(),
                };
                let pinned = suites
                    .iter()
                    .filter(|s| is_pa2_kind(&kind_of(s)) && self.kind.as_ref().is_none_or(|k| *k == kind_of(s)))
                    .find(|s| own.is_some() && s.get("manifest_sha3_512").and_then(|x| x.as_str()) == own.as_deref());
                match pinned {
                    Some(s) => s,
                    None => suites
                        .iter()
                        .filter(|s| is_pa2_kind(&kind_of(s)) && s.get("active_next").and_then(|x| x.as_bool()) == Some(true))
                        .filter(|s| self.kind.as_ref().is_none_or(|k| *k == kind_of(s)))
                        .max_by_key(|s| id(s))
                        .ok_or_else(|| WalletError::Format("the node accepts no payment-air suite in the next block (getpaymentsuites); pass --pa2-suite to name one".into()))?,
                }
            }
        };
        let suite = id(s).and_then(|n| u16::try_from(n).ok()).ok_or_else(|| WalletError::Format("getpaymentsuites: bad suite id".into()))?;
        let manifest = match &self.manifest_sha3_512 {
            Some(m) => m.clone(),
            None => s.get("manifest_sha3_512").and_then(|x| x.as_str()).ok_or_else(|| WalletError::Format(format!("the node reports no key manifest for payment suite {suite}")))?.to_string(),
        };
        Ok(Pa2Config { exe: self.exe.clone(), suite, kind: self.kind.clone().unwrap_or_else(|| kind_of(s)), keys: self.keys.clone(), manifest_sha3_512: manifest, cache })
    }
}

/// Move the configured payment-air suite to `alt` when the node accepts `alt` and either not the
/// configured one or only an older one: after a payment suite fork the wallet proves with the new
/// suite and, until the old one retires, the node accepts both.
pub fn follow_node(cfg: &mut ProverConfig, alt: &mut Option<Pa2Config>, rpc: &mut dyn crate::NodeRpc) -> Result<(), WalletError> {
    follow_node_among(cfg, alt.as_mut_slice(), rpc)
}

/// [`follow_node`] with several suites to move to: the configured suite becomes the newest one
/// of `alts` the node accepts in the next block when it does not accept the configured one or
/// accepts a newer one, and the configured one takes its place in `alts`. A wallet that ships
/// the keys of two forks proves with the right suite before, between and after them.
pub fn follow_node_among(cfg: &mut ProverConfig, alts: &mut [Pa2Config], rpc: &mut dyn crate::NodeRpc) -> Result<(), WalletError> {
    let Some(cur) = cfg.pa2.as_mut() else { return Ok(()) };
    if alts.is_empty() {
        return Ok(());
    }
    let v = rpc.call("getpaymentsuites", serde_json::json!({}))?;
    let suites = v.get("suites").and_then(|s| s.as_array()).ok_or_else(|| WalletError::Format("getpaymentsuites: bad answer".into()))?;
    let accepts = |p: &Pa2Config| {
        suites.iter().any(|s| {
            s.get("suite").and_then(|x| x.as_u64()) == Some(u64::from(p.suite))
                && s.get("kind").and_then(|x| x.as_str()) == Some(p.kind.as_str())
                && s.get("manifest_sha3_512").and_then(|x| x.as_str()) == Some(p.manifest_sha3_512.trim().to_ascii_lowercase().as_str())
                && s.get("active_next").and_then(|x| x.as_bool()) == Some(true)
        })
    };
    let Some(best) = (0..alts.len()).filter(|&k| accepts(&alts[k])).max_by_key(|&k| alts[k].suite) else { return Ok(()) };
    if alts[best].suite > cur.suite || !accepts(cur) {
        std::mem::swap(cur, &mut alts[best]);
    }
    Ok(())
}

/// Compare the payment-air configuration with the node's suites (`getpaymentsuites`): the suite
/// must exist with the same kind and manifest digest and accept the next block. Nothing to check
/// for the OpenVM prover.
pub fn check_suite(cfg: &ProverConfig, rpc: &mut dyn crate::NodeRpc) -> Result<(), WalletError> {
    let Some(p) = &cfg.pa2 else { return Ok(()) };
    let v = rpc.call("getpaymentsuites", serde_json::json!({}))?;
    let suites = v.get("suites").and_then(|s| s.as_array()).ok_or_else(|| WalletError::Format("getpaymentsuites: bad answer".into()))?;
    let s = suites
        .iter()
        .find(|s| s.get("suite").and_then(|x| x.as_u64()) == Some(p.suite as u64))
        .ok_or_else(|| WalletError::Format(format!("the node has no payment suite {}", p.suite)))?;
    if s.get("kind").and_then(|x| x.as_str()) != Some(p.kind.as_str()) {
        return Err(WalletError::Format(format!("payment suite {} is not of kind {} on the node", p.suite, p.kind)));
    }
    if s.get("manifest_sha3_512").and_then(|x| x.as_str()) != Some(p.manifest_sha3_512.trim().to_ascii_lowercase().as_str()) {
        return Err(WalletError::Format(format!("payment suite {}: the node pins another key manifest than this wallet", p.suite)));
    }
    if s.get("active_next").and_then(|x| x.as_bool()) != Some(true) {
        return Err(WalletError::Format(format!("payment suite {} is not active for the next block", p.suite)));
    }
    // the prover build must use the suite's parameter set (from the node, not a constant here,
    // so a new parameter set is a new suite and needs no wallet change)
    let want = s
        .get("params_id")
        .and_then(|x| x.as_str())
        .ok_or_else(|| WalletError::Format(format!("the node does not report params_id for payment suite {} (update z0d)", p.suite)))?;
    let info = prover_info(p)?;
    if info.params_id != want {
        return Err(WalletError::Format(format!(
            "pa2-prover proves params {} but payment suite {} uses {want}",
            info.params_id, p.suite
        )));
    }
    Ok(())
}

/// What `pa2-prover info` reports about its build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pa2Info {
    pub backend: String,
    pub zeroize_on_free: bool,
    pub params_id: String,
}

/// Longest a prover may take over a question that needs no proof (`info`, `binding`).
const SHORT_CALL: Duration = Duration::from_secs(60);
/// How long a prover that did not answer `info` is not asked again.
const SILENT_RETRY: Duration = Duration::from_secs(600);

/// [`Command::output`] with a time limit: a program still running after `limit` is stopped.
fn output_within(cmd: &mut Command, limit: Duration) -> std::io::Result<std::process::Output> {
    let mut child = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let read = |from: Option<Box<dyn std::io::Read + Send>>| {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut f) = from {
                let _ = f.read_to_end(&mut buf);
            }
            let _ = tx.send(buf);
        });
        rx
    };
    let stdout = read(child.stdout.take().map(|p| Box::new(p) as _));
    let stderr = read(child.stderr.take().map(|p| Box::new(p) as _));
    let end = Instant::now() + limit;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= end {
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, format!("no answer within {} s", limit.as_secs())));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let rest = Duration::from_secs(2);
    Ok(std::process::Output { status, stdout: stdout.recv_timeout(rest).unwrap_or_default(), stderr: stderr.recv_timeout(rest).unwrap_or_default() })
}

/// Lock `m`, giving up when `cancel` is set: another thread may hold it for minutes (making
/// proving keys).
fn lock_unless<'a, T>(m: &'a std::sync::Mutex<T>, cancel: &AtomicBool) -> Result<std::sync::MutexGuard<'a, T>, WalletError> {
    loop {
        match m.try_lock() {
            Ok(g) => return Ok(g),
            Err(std::sync::TryLockError::Poisoned(e)) => return Ok(e.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) if cancel.load(Ordering::Relaxed) => return Err(WalletError::Format("cancelled".into())),
            Err(std::sync::TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

/// The answers of `pa2-prover info` seen in this process, by executable, size and change time.
type InfoKey = (PathBuf, u64, Option<std::time::SystemTime>);
static INFO: std::sync::Mutex<Vec<(InfoKey, Pa2Info)>> = std::sync::Mutex::new(Vec::new());
static SILENT: std::sync::Mutex<Vec<(InfoKey, Instant)>> = std::sync::Mutex::new(Vec::new());

/// Run `pa2-prover info` and check the build is safe to hand witness data to: a CUDA build must
/// zero freed device memory (`zeroize_on_free`; the CUDA prover reports it only if
/// the feature is compiled in and its runtime probe passes). The answer is kept while the file
/// stays the same.
pub fn prover_info(p: &Pa2Config) -> Result<Pa2Info, WalletError> {
    exe_info(&p.exe)
}

fn exe_info(exe: &Path) -> Result<Pa2Info, WalletError> {
    let key = std::fs::metadata(exe).ok().map(|m| (exe.to_path_buf(), m.len(), m.modified().ok()));
    let mut seen = INFO.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, info)) = key.as_ref().and_then(|k| seen.iter().find(|(s, _)| s == k)) {
        return Ok(info.clone());
    }
    let mut silent = SILENT.lock().unwrap_or_else(|e| e.into_inner());
    silent.retain(|(_, t)| t.elapsed() < SILENT_RETRY);
    if key.as_ref().is_some_and(|k| silent.iter().any(|(s, _)| s == k)) {
        return Err(WalletError::Format("pa2-prover does not answer".into()));
    }
    let asked = Instant::now();
    let info = match run_info(exe) {
        Ok(info) => info,
        Err(e) => {
            silent.extend(key.filter(|_| asked.elapsed() >= SHORT_CALL).map(|k| (k, Instant::now())));
            return Err(e);
        }
    };
    if let Some(k) = key {
        seen.retain(|(s, _)| s.0 != k.0);
        seen.push((k, info.clone()));
    }
    Ok(info)
}

fn run_info(exe: &Path) -> Result<Pa2Info, WalletError> {
    let out = output_within(command(exe).arg("info"), SHORT_CALL)
        .map_err(|e| WalletError::Format(format!("cannot start pa2-prover {}: {e}", exe.display())))?;
    let line = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = line
        .lines()
        .rev()
        .find_map(|l| serde_json::from_str(l).ok())
        .ok_or_else(|| WalletError::Format("pa2-prover info: no JSON answer".into()))?;
    if let Some(e) = v.get("error").and_then(|e| e.as_str()) {
        return Err(WalletError::Format(format!("pa2-prover info: {e}")));
    }
    let info = Pa2Info {
        backend: v.get("backend").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        zeroize_on_free: v.get("zeroize_on_free").and_then(|x| x.as_bool()) == Some(true),
        params_id: v.get("params_id").and_then(|x| x.as_str()).unwrap_or("").to_string(),
    };
    match info.backend.as_str() {
        "cpu" => {}
        "cuda" if info.zeroize_on_free => {}
        "cuda" => {
            return Err(WalletError::Format(
                "pa2-prover is a CUDA build that does not zero freed device memory; refusing to give it the payment witness".into(),
            ))
        }
        b => return Err(WalletError::Format(format!("pa2-prover reports an unknown backend `{b}`"))),
    }
    Ok(info)
}

/// The raw input inside the OpenVM prover input (`{"input":["0x01<hex>"]}`).
fn transport_bytes(prover_input: &[u8]) -> Result<Zeroizing<Vec<u8>>, WalletError> {
    let (pre, post) = (b"{\"input\":[\"0x01".as_slice(), b"\"]}".as_slice());
    if prover_input.len() < pre.len() + post.len() || !prover_input.starts_with(pre) || !prover_input.ends_with(post) {
        return Err(WalletError::Format("unexpected prover input framing".into()));
    }
    let hexpart = &prover_input[pre.len()..prover_input.len() - post.len()];
    let mut out = Zeroizing::new(vec![0u8; hexpart.len() / 2]);
    hex::decode_to_slice(hexpart, &mut out).map_err(|_| WalletError::Format("prover input hex".into()))?;
    Ok(out)
}

/// Expected duration of one payment-air proof on the CPU, for progress estimates.
pub const PA2_EXPECTED_PROVE_SECS: u64 = 60;

/// How long a starting `pa2-prover serve` may take to check its manifest and report ready.
const PA2_READY_SECS: u64 = 120;
/// The longest wait for a warm answer while the server runs (it may be making proving keys).
const PA2_WARM_SECS: u64 = 1800;

/// The running `pa2-prover serve` of this wallet process (payment-air DESIGN 17): started on the
/// first payment-air proof and kept for the next ones, so the proving key and its preprocessed
/// data are loaded once per session. The channel is the server's stdin/stdout pipes (no network
/// port); the server exits when the wallet closes its stdin, which the operating system does
/// when the wallet process ends. [`stop_pa2_server`] stops it explicitly.
static PA2_SERVER: std::sync::Mutex<Option<Pa2Server>> = std::sync::Mutex::new(None);

/// What a server was started with: suite, nice, device and threads.
type ServerKey = (Pa2Config, Option<i32>, Option<String>, Option<usize>);

fn server_key(cfg: &ProverConfig, p: &Pa2Config) -> ServerKey {
    (p.clone(), cfg.nice, cfg.device.clone(), cfg.threads)
}

struct Pa2Server {
    /// The configuration it was started with (a different one restarts it).
    key: ServerKey,
    /// The local process; `None` for a server behind a TCP address.
    child: Option<std::process::Child>,
    /// Its stdin pipe, or the socket.
    input: Box<dyn Write + Send>,
    /// Its stdout (or the socket), line by line (progress, `ready`, `proof`, `error`; no secrets).
    lines: mpsc::Receiver<String>,
    /// `params_id` of its ready line.
    params_id: String,
    /// `backend` of its ready line (`cuda` or `cpu`).
    backend: String,
    /// Shapes whose proving keys it has loaded ahead (`warm 1x2`).
    warmed: Vec<&'static str>,
}

impl Drop for Pa2Server {
    fn drop(&mut self) {
        // The input closes with the struct, which ends an idle server; a local proof in
        // progress is killed.
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Pa2Server {
    fn is_running(&mut self) -> bool {
        self.child.as_mut().is_none_or(|c| matches!(c.try_wait(), Ok(None)))
    }
}

/// Provers whose CUDA build died during a proof or before it was ready: with device `auto` they
/// prove on the CPU for the rest of the session.
static GPU_FAILED: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

fn gpu_failed(exe: &Path) -> bool {
    GPU_FAILED.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|e| e == exe)
}

fn set_gpu_failed(exe: &Path) {
    let mut failed = GPU_FAILED.lock().unwrap_or_else(|e| e.into_inner());
    if !failed.iter().any(|e| e == exe) {
        failed.push(exe.to_path_buf());
    }
}

/// The `--device` the server gets: the configured one, or `cpu` once the GPU failed under `auto`.
fn device_arg(cfg: &ProverConfig, p: &Pa2Config) -> Option<String> {
    match cfg.device.as_deref() {
        None | Some("auto") if gpu_failed(&p.exe) => Some("cpu".into()),
        _ => cfg.device.clone(),
    }
}

/// Whether a failed GPU may be retried on the CPU: not when the user asked for the GPU only.
fn cpu_retry(cfg: &ProverConfig, p: &Pa2Config) -> bool {
    matches!(cfg.device.as_deref(), None | Some("auto")) && !gpu_failed(&p.exe)
}

/// Stop the payment-air prover server, if one runs (wallet shutdown, settings change).
pub fn stop_pa2_server() {
    *PA2_SERVER.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Start this process's `pa2-prover serve` in the background, so that the first payment does
/// not wait for it (and the shipped proving keys are in the cache by then), and have it load
/// the keys of the likely payment shapes: 1 -> 2, and 2 -> 2 for a wallet with `notes` of two
/// or more. A failure here is reported by the first proof.
pub fn warm_pa2_server(cfg: &ProverConfig, notes: usize) {
    let Some(p) = cfg.pa2.clone() else { return };
    if cfg.check().is_err() {
        return;
    }
    let cfg = cfg.clone();
    let _ = std::thread::Builder::new().name("z0-pa2-warm".into()).spawn(move || {
        let mut held = PA2_SERVER.lock().unwrap_or_else(|e| e.into_inner());
        let key = server_key(&cfg, &p);
        if !held.as_mut().is_some_and(|s| s.key == key && s.is_running()) {
            *held = start_pa2_server(&cfg, &p, &mut |_| {}, &AtomicBool::new(false), Instant::now()).ok();
        }
        let shapes: &[&'static str] = if notes >= 2 { &["1x2", "2x2"] } else { &["1x2"] };
        if held.as_mut().is_some_and(|s| !warm_shapes(s, shapes)) {
            *held = None;
        }
    });
}

/// Ask the server to load the keys of `shapes` and wait for each answer, so that no line of it
/// is taken for a proof's. A shape the key package lacks is no error. Making a missing proving
/// key can take minutes on a busy machine, so the wait lasts while the server runs, up to
/// [`PA2_WARM_SECS`]. `false`: the server stopped or never answered, and it is not used again.
fn warm_shapes(server: &mut Pa2Server, shapes: &[&'static str]) -> bool {
    for shape in shapes {
        if server.child.is_none() || server.warmed.contains(shape) {
            continue;
        }
        if writeln!(server.input, "warm {shape}").and_then(|_| server.input.flush()).is_err() {
            return false;
        }
        let deadline = Instant::now() + Duration::from_secs(PA2_WARM_SECS);
        loop {
            let line = match server.lines.recv_timeout(Duration::from_secs(1)) {
                Ok(line) => line,
                Err(mpsc::RecvTimeoutError::Timeout) if server.is_running() && Instant::now() < deadline => continue,
                Err(_) => return false,
            };
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else { continue };
            if v.get("warm").is_some() || v.get("error").is_some() || v.get("proof").is_some() {
                break;
            }
        }
        server.warmed.push(shape);
    }
    true
}

fn line_reader(from: impl std::io::Read + Send + 'static) -> mpsc::Receiver<String> {
    let (tx, lines) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(from).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    lines
}

/// Wait for the server's ready line and check its build before any witness byte is sent: a
/// CUDA build must zero freed device memory (zeroize-on-free).
fn wait_ready(server: &mut Pa2Server, what: &str, within: Duration, progress: &mut dyn FnMut(&ProveProgress), cancel: &AtomicBool, started: Instant) -> Result<(), WalletError> {
    let deadline = Instant::now() + within;
    loop {
        match server.lines.recv_timeout(Duration::from_millis(250)) {
            Ok(line) => {
                let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else { continue };
                if let Some(e) = v.get("error").and_then(|e| e.as_str()) {
                    return Err(WalletError::Format(format!("{what}: {e}")));
                }
                if v.get("ready").and_then(|r| r.as_bool()) != Some(true) {
                    continue;
                }
                server.params_id = v.get("params_id").and_then(|x| x.as_str()).unwrap_or("").to_string();
                server.backend = v.get("backend").and_then(|x| x.as_str()).unwrap_or("").to_string();
                return match v.get("backend").and_then(|b| b.as_str()) {
                    Some("cpu") => Ok(()),
                    Some("cuda") if v.get("zeroize_on_free").and_then(|z| z.as_bool()) == Some(true) => Ok(()),
                    Some("cuda") => Err(WalletError::Format(
                        "pa2-prover is a CUDA build that does not zero freed device memory; refusing to give it the payment witness".into(),
                    )),
                    b => Err(WalletError::Format(format!("pa2-prover reports an unknown backend {b:?}"))),
                };
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if cancel.load(Ordering::Relaxed) {
                    return Err(WalletError::Format("proving cancelled".into()));
                }
                if Instant::now() > deadline {
                    return Err(WalletError::Format(format!("{what} did not become ready within {} s", within.as_secs())));
                }
                let elapsed = started.elapsed();
                let estimate = (elapsed.as_secs_f64() / PA2_EXPECTED_PROVE_SECS as f64).min(0.99);
                progress(&ProveProgress { elapsed, estimate, last_line: "pa2-prover: starting".into() });
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(WalletError::Format(format!("{what} exited before it was ready")));
            }
        }
    }
}

/// The faster builds shipped beside `exe` that this CPU can run, fastest first: the AVX-512
/// build (`pa2-prover-avx512`, made for x86-64-v4) and the AVX2 build (`pa2-prover-avx2`). Same
/// parameters and proofs as the baseline x86-64 build, and faster.
pub fn fast_twins(exe: &Path) -> Vec<PathBuf> {
    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::is_x86_feature_detected as has;
        let Some(stem) = exe.file_stem().and_then(|s| s.to_str()) else { return Vec::new() };
        let mut builds = Vec::new();
        // the AVX-512 build is made for x86-64-v4
        if has!("avx512f") && has!("avx512bw") && has!("avx512cd") && has!("avx512dq") && has!("avx512vl")
            && has!("avx2") && has!("fma") && has!("bmi1") && has!("bmi2") && has!("lzcnt") && has!("movbe") && has!("f16c")
        {
            builds.push("avx512");
        }
        if has!("avx2") {
            builds.push("avx2");
        }
        builds
            .into_iter()
            .map(|b| exe.with_file_name(format!("{stem}-{b}{}", std::env::consts::EXE_SUFFIX)))
            .filter(|t| t.is_file())
            .collect()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = exe;
        Vec::new()
    }
}

/// The fastest of [`fast_twins`].
pub fn fast_twin(exe: &Path) -> Option<PathBuf> {
    fast_twins(exe).into_iter().next()
}

/// Copy the proving keys shipped with a key package (`<keys>/cache`) into the user's cache, where
/// missing. The prover checks each against the manifest before use and rebuilds a bad one, so
/// a stale or damaged copy costs only the key generation it would have cost anyway.
pub fn seed_cache(from: &Path, to: &Path) -> usize {
    let Ok(dir) = std::fs::read_dir(from) else { return 0 };
    let mut copied = 0;
    for e in dir.flatten() {
        let name = e.file_name();
        let Some(bin) = name.to_str().filter(|n| n.starts_with("pk2_") && n.ends_with(".bin")) else { continue };
        let sum = format!("{}.sha3", bin.trim_end_matches(".bin"));
        if to.join(bin).is_file() || !from.join(&sum).is_file() || std::fs::create_dir_all(to).is_err() {
            continue;
        }
        let tmp = to.join(format!("{bin}.seed"));
        let ok = std::fs::copy(e.path(), &tmp).is_ok()
            && std::fs::copy(from.join(&sum), to.join(&sum)).is_ok()
            && std::fs::rename(&tmp, to.join(bin)).is_ok();
        let _ = std::fs::remove_file(&tmp);
        copied += usize::from(ok);
    }
    copied
}

fn start_pa2_server(
    cfg: &ProverConfig,
    p: &Pa2Config,
    progress: &mut dyn FnMut(&ProveProgress),
    cancel: &AtomicBool,
    started: Instant,
) -> Result<Pa2Server, WalletError> {
    seed_cache(&p.keys.join("cache"), &p.cache);
    for twin in fast_twins(&p.exe) {
        // a twin gets the witness only if it is a CPU build of the parameters checked with the node
        let same = |i: &Pa2Info| i.backend == "cpu";
        if let (Ok(a), Ok(b)) = (exe_info(&p.exe), exe_info(&twin)) {
            if same(&b) && a.params_id == b.params_id {
                match spawn_pa2_server(cfg, p, &twin, progress, cancel, started) {
                    Ok(s) if s.params_id == a.params_id => return Ok(s),
                    Err(e) if cancel.load(Ordering::Relaxed) => return Err(e),
                    _ => {}
                }
            }
        }
    }
    spawn_pa2_server(cfg, p, &p.exe, progress, cancel, started)
}

fn spawn_pa2_server(
    cfg: &ProverConfig,
    p: &Pa2Config,
    exe: &Path,
    progress: &mut dyn FnMut(&ProveProgress),
    cancel: &AtomicBool,
    started: Instant,
) -> Result<Pa2Server, WalletError> {
    let mut cmd = match cfg.nice {
        Some(n) if cfg!(unix) => {
            let mut c = command("nice");
            c.arg("-n").arg(n.to_string()).arg(exe);
            c
        }
        _ => command(exe),
    };
    cmd.arg("serve")
        .arg("--kind")
        .arg(&p.kind)
        .arg("--keys")
        .arg(&p.keys)
        .arg("--manifest")
        .arg(p.manifest_sha3_512.trim())
        .arg("--cache")
        .arg(&p.cache)
        .args(device_arg(cfg, p).iter().flat_map(|d| ["--device", d.as_str()]))
        .envs(cfg.threads.map(|t| ("RAYON_NUM_THREADS", t.to_string())))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().map_err(|e| WalletError::Format(format!("cannot start pa2-prover {}: {e}", exe.display())))?;
    let (stdin, stdout) = match (child.stdin.take(), child.stdout.take()) {
        (Some(i), Some(o)) => (i, o),
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(WalletError::Format("pa2-prover: no pipes".into()));
        }
    };
    let mut server = Pa2Server { key: server_key(cfg, p), child: Some(child), input: Box::new(stdin), lines: line_reader(stdout), params_id: String::new(), backend: String::new(), warmed: Vec::new() };
    wait_ready(&mut server, "pa2-prover serve", Duration::from_secs(PA2_READY_SECS), progress, cancel, started)?;
    Ok(server)
}

/// How long a remote prover may take to accept the connection and report ready.
const REMOTE_READY_SECS: u64 = 20;

/// Connect to a `pa2-prover serve` behind a TCP address (`host:port`): the same lines as over
/// the pipes of a local one, in the clear. The far side starts or holds its prover with its own
/// key directory; its ready line is checked like a local one.
fn connect_pa2_server(cfg: &ProverConfig, p: &Pa2Config, address: &str, progress: &mut dyn FnMut(&ProveProgress), cancel: &AtomicBool, started: Instant) -> Result<Pa2Server, WalletError> {
    use std::net::{TcpStream, ToSocketAddrs};
    let bad = |e: String| WalletError::Format(format!("remote prover {address}: {e}"));
    let within = Duration::from_secs(REMOTE_READY_SECS);
    let mut last = "no address".to_string();
    let mut stream = None;
    for a in address.to_socket_addrs().map_err(|e| bad(e.to_string()))? {
        match TcpStream::connect_timeout(&a, within) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last = e.to_string(),
        }
    }
    let stream = stream.ok_or_else(|| bad(last))?;
    let _ = stream.set_nodelay(true);
    let reader = stream.try_clone().map_err(|e| bad(e.to_string()))?;
    let mut server = Pa2Server { key: server_key(cfg, p), child: None, input: Box::new(stream), lines: line_reader(reader), params_id: String::new(), backend: String::new(), warmed: Vec::new() };
    wait_ready(&mut server, &format!("remote prover {address}"), within, progress, cancel, started)?;
    Ok(server)
}

/// One proof on a running server. `Err((e, gone))`: `gone` when the server must not be used
/// again (it stopped answering, the proof was cancelled or took longer than `limit`).
fn request_proof(server: &mut Pa2Server, dev_net: Zeroizing<Vec<u8>>, limit: Option<Duration>, progress: &mut dyn FnMut(&ProveProgress), cancel: &AtomicBool, started: Instant) -> Result<Vec<u8>, (WalletError, bool)> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut request = Zeroizing::new(String::with_capacity(6 + 2 * dev_net.len() + 1));
    request.push_str("prove ");
    for b in dev_net.iter() {
        request.push(HEX[(b >> 4) as usize] as char);
        request.push(HEX[(b & 15) as usize] as char);
    }
    request.push('\n');
    drop(dev_net);
    let sent = server.input.write_all(request.as_bytes()).and_then(|_| server.input.flush());
    drop(request);
    if let Err(e) = sent {
        return Err((WalletError::Format(format!("pa2-prover serve: {e}")), true));
    }
    let asked = Instant::now();
    let mut last_line = String::from("pa2-prover: witness");
    loop {
        match server.lines.recv_timeout(Duration::from_millis(250)) {
            Ok(line) => {
                let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else { continue };
                if let Some(h) = v.get("proof").and_then(|x| x.as_str()) {
                    return hex::decode(h).map_err(|_| (WalletError::Format("pa2-prover: proof is not hex".into()), false));
                }
                if let Some(e) = v.get("error").and_then(|e| e.as_str()) {
                    return Err((WalletError::Format(format!("pa2-prover failed: {e}")), false));
                }
                if let Some(ph) = v.get("phase").and_then(|e| e.as_str()) {
                    last_line = match ph {
                        "cpu_fallback" => "pa2-prover: this payment does not fit the GPU memory, proving on the CPU".into(),
                        ph => format!("pa2-prover: {ph}"),
                    };
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if cancel.load(Ordering::Relaxed) {
                    return Err((WalletError::Format("proving cancelled".into()), true));
                }
                if limit.is_some_and(|l| asked.elapsed() > l) {
                    return Err((WalletError::Format(format!("no proof within {} s ({last_line})", limit.map_or(0, |l| l.as_secs()))), true));
                }
                let elapsed = started.elapsed();
                let estimate = (elapsed.as_secs_f64() / PA2_EXPECTED_PROVE_SECS as f64).min(0.99);
                progress(&ProveProgress { elapsed, estimate, last_line: last_line.clone() });
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err((WalletError::Format(format!("pa2-prover exited during the proof ({last_line})")), true));
            }
        }
    }
}

/// One proof on the local server kept in `held` (started on first use, restarted when the
/// configuration changed or it died). Under device `auto`, a CUDA server that dies before it is
/// ready or during the proof is replaced by a CPU one, which proves the same input.
fn prove_local(held: &mut Option<Pa2Server>, cfg: &ProverConfig, p: &Pa2Config, dev_net: Zeroizing<Vec<u8>>, progress: &mut dyn FnMut(&ProveProgress), cancel: &AtomicBool, started: Instant) -> Result<Vec<u8>, WalletError> {
    let key = server_key(cfg, p);
    if held.as_mut().is_some_and(|s| s.key != key || !s.is_running()) {
        *held = None;
    }
    if held.is_none() {
        let server = match start_pa2_server(cfg, p, progress, cancel, started) {
            Err(e) if cpu_retry(cfg, p) && !cancel.load(Ordering::Relaxed) && e.to_string().contains("exited before it was ready") => {
                set_gpu_failed(&p.exe);
                start_pa2_server(cfg, p, progress, cancel, started)?
            }
            r => r?,
        };
        *held = Some(server);
    }
    let Some(server) = held.as_mut() else { unreachable!("started above") };
    let again = (server.backend == "cuda" && cpu_retry(cfg, p)).then(|| dev_net.clone());
    let first = request_proof(server, dev_net, None, progress, cancel, started);
    let (e, gone) = match first {
        Ok(proof) => return Ok(proof),
        Err(f) => f,
    };
    if gone {
        *held = None;
    }
    let Some(dev_net) = again.filter(|_| gone && !cancel.load(Ordering::Relaxed)) else { return Err(e) };
    set_gpu_failed(&p.exe);
    let elapsed = started.elapsed();
    progress(&ProveProgress { elapsed, estimate: 0.0, last_line: "pa2-prover: the graphics card failed, proving on the CPU".into() });
    let server = held.insert(start_pa2_server(cfg, p, progress, cancel, started)?);
    request_proof(server, dev_net, None, progress, cancel, started).map_err(|(e, gone)| {
        if gone {
            *held = None;
        }
        e
    })
}

/// Payment-air proof through this process's `pa2-prover serve` (started on first use). The
/// input goes to the server over its stdin pipe and never touches the disk; the
/// request buffer is zeroed after sending, and the server zeroes its copy after the proof.
fn prove_pa2(cfg: &ProverConfig, p: &Pa2Config, input: &[u8], progress: &mut dyn FnMut(&ProveProgress), cancel: &AtomicBool) -> Result<ProofOutput, WalletError> {
    cfg.check()?;
    let dev_net = transport_bytes(input)?;
    let started = Instant::now();
    let mut guard = lock_unless(&PA2_SERVER, cancel)?;
    let proof = prove_local(&mut guard, cfg, p, dev_net, progress, cancel, started)?;
    Ok(ProofOutput { proof, elapsed: started.elapsed(), proof_suite: p.suite })
}

/// One prover of the wallet server (`z0-wallet-rpc --provers`): its own `pa2-prover serve`,
/// local or behind a TCP address, kept between proofs. Several seats prove at the same time.
pub struct Pa2Seat {
    cfg: ProverConfig,
    /// `host:port` of a remote prover; `None`: this seat proves on this machine.
    remote: Option<String>,
    /// Longest a remote prover may take for one proof before the local one takes over.
    remote_limit: Duration,
    own: std::sync::Mutex<Option<Pa2Server>>,
    /// The local prover the remote seats share when their remote fails (one proof at a time).
    fallback: std::sync::Arc<std::sync::Mutex<Option<Pa2Server>>>,
    /// This machine's prover slot, taken for a local proof that follows a remote failure.
    slot: crate::prover_slot::ProverSlot,
}

impl Pa2Seat {
    /// `n` seats (at least one, and one per remote address) for the payment-air prover of
    /// `cfg`: seat `i` proves at `remotes[i]` when there is one, else on this machine.
    pub fn seats(cfg: &ProverConfig, n: usize, remotes: &[String], remote_limit: Duration, slot: &crate::prover_slot::ProverSlot) -> Result<Vec<std::sync::Arc<Self>>, WalletError> {
        if cfg.pa2.is_none() {
            return Err(WalletError::Format("several provers and remote provers need the payment-air prover (--prover-kind pa2)".into()));
        }
        for r in remotes {
            if r.rsplit_once(':').is_none_or(|(host, port)| host.is_empty() || port.parse::<u16>().is_err()) {
                return Err(WalletError::Format(format!("remote prover `{r}`: expected host:port")));
            }
        }
        let fallback = std::sync::Arc::new(std::sync::Mutex::new(None));
        Ok((0..n.max(remotes.len()).max(1))
            .map(|i| std::sync::Arc::new(Self { cfg: cfg.clone(), remote: remotes.get(i).cloned(), remote_limit, own: std::sync::Mutex::new(None), fallback: fallback.clone(), slot: slot.clone() }))
            .collect())
    }

    /// Whether this seat proves on this machine.
    pub fn is_local(&self) -> bool {
        self.remote.is_none()
    }

    /// As [`prove`] on this seat. A remote prover that cannot be reached, answers with an error
    /// or exceeds its time is left for this proof: the local prover proves it instead.
    pub fn prove(&self, input: &[u8], progress: &mut dyn FnMut(&ProveProgress), cancel: &AtomicBool) -> Result<ProofOutput, WalletError> {
        self.cfg.check()?;
        let Some(p) = &self.cfg.pa2 else { return Err(WalletError::Format("not a payment-air prover".into())) };
        let started = Instant::now();
        let done = |proof| ProofOutput { proof, elapsed: started.elapsed(), proof_suite: p.suite };
        let Some(address) = &self.remote else {
            let mut own = lock_unless(&self.own, cancel)?;
            return prove_local(&mut own, &self.cfg, p, transport_bytes(input)?, progress, cancel, started).map(done);
        };
        match self.prove_remote(p, address, input, progress, cancel, started) {
            Ok(proof) => return Ok(done(proof)),
            Err(e) if cancel.load(Ordering::Relaxed) => return Err(e),
            Err(e) => eprintln!("z0-wallet: {e}; proving on this machine"),
        }
        let _slot = self.slot.acquire(&mut || {})?;
        let mut local = lock_unless(&self.fallback, cancel)?;
        prove_local(&mut local, &self.cfg, p, transport_bytes(input)?, progress, cancel, started).map(done)
    }

    fn prove_remote(&self, p: &Pa2Config, address: &str, input: &[u8], progress: &mut dyn FnMut(&ProveProgress), cancel: &AtomicBool, started: Instant) -> Result<Vec<u8>, WalletError> {
        let mut own = self.own.lock().unwrap_or_else(|e| e.into_inner());
        if own.is_none() {
            let server = connect_pa2_server(&self.cfg, p, address, progress, cancel, started)?;
            // The witness goes only to a prover of the parameter set the local one has, which
            // is the one compared with the node.
            let local = prover_info(p)?.params_id;
            if server.params_id != local {
                return Err(WalletError::Format(format!("remote prover {address} proves params {} and the local pa2-prover {local}", server.params_id)));
            }
            *own = Some(server);
        }
        let Some(server) = own.as_mut() else { unreachable!("connected above") };
        request_proof(server, transport_bytes(input)?, Some(self.remote_limit), progress, cancel, started).map_err(|(e, _)| {
            // Whatever failed, the next proof starts with a new connection.
            *own = None;
            WalletError::Format(format!("remote prover {address}: {e}"))
        })
    }
}

/// Temporary private directory, wiped and removed on drop.
struct WorkDir(PathBuf);

impl WorkDir {
    fn create(base: &Path) -> Result<Self, WalletError> {
        let mut tag = [0u8; 8];
        getrandom::fill(&mut tag).map_err(|_| WalletError::Keys("operating system entropy unavailable".into()))?;
        let dir = base.join(format!("z0-wallet-prove-{}-{}", std::process::id(), hex::encode(tag)));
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
        let input = self.0.join("input.json");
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

/// The prover logs with terminal colours; keep the text.
fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // CSI: ESC [ ... final byte in @..~
            if chars.next() == Some('[') {
                for d in chars.by_ref() {
                    if ('@'..='~').contains(&d) {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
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

/// Run the prover on `input` (the `PreparedSend::prover_input` bytes). Calls `progress` about
/// once a second; returns `Err` with "cancelled" if `cancel` becomes true (the prover is killed).
pub fn prove(cfg: &ProverConfig, input: &[u8], progress: &mut dyn FnMut(&ProveProgress), cancel: &AtomicBool) -> Result<ProofOutput, WalletError> {
    if let Some(p) = &cfg.pa2 {
        return prove_pa2(cfg, p, input, progress, cancel);
    }
    cfg.check()?;
    let base = cfg.work_dir.clone().unwrap_or_else(std::env::temp_dir);
    let work = WorkDir::create(&base)?;
    let input_path = work.0.join("input.json");
    let out_dir = work.0.join("out");
    write_private_file(&input_path, input)?;

    let args: Vec<std::ffi::OsString> = vec![
        cfg.openvm_toml.clone().into(),
        cfg.vmexe.clone().into(),
        input_path.clone().into(),
        cfg.log_stacked_height.to_string().into(),
        cfg.segment_max_memory.to_string().into(),
        out_dir.clone().into(),
    ];
    let mut cmd = match cfg.nice {
        Some(n) if cfg!(unix) => {
            let mut c = command("nice");
            c.arg("-n").arg(n.to_string()).arg(&cfg.prover);
            c
        }
        _ => command(&cfg.prover),
    };
    cmd.args(&args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let started = Instant::now();
    let mut child = cmd.spawn().map_err(|e| WalletError::Format(format!("cannot start the prover {}: {e}", cfg.prover.display())))?;
    let (tx, rx) = mpsc::channel::<String>();
    for stream in [child.stderr.take().map(|s| Box::new(s) as Box<dyn std::io::Read + Send>), child.stdout.take().map(|s| Box::new(s) as Box<dyn std::io::Read + Send>)]
        .into_iter()
        .flatten()
    {
        let tx = tx.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(stream).lines().map_while(Result::ok) {
                if tx.send(strip_ansi(&line)).is_err() {
                    break;
                }
            }
        });
    }
    drop(tx);
    let mut last_line = String::new();
    let mut tail: Vec<String> = Vec::new();
    let status = loop {
        while let Ok(line) = rx.try_recv() {
            tail.push(line.clone());
            if tail.len() > 20 {
                tail.remove(0);
            }
            last_line = line;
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
                let estimate = (elapsed.as_secs_f64() / EXPECTED_PROVE_SECS as f64).min(0.99);
                progress(&ProveProgress { elapsed, estimate, last_line: last_line.clone() });
                std::thread::sleep(Duration::from_millis(1000));
            }
        }
    };
    // Drain what is left of the log.
    while let Ok(line) = rx.recv_timeout(Duration::from_millis(200)) {
        tail.push(line);
        if tail.len() > 20 {
            tail.remove(0);
        }
    }
    if !status.success() {
        return Err(WalletError::Format(format!("the prover failed ({status}); last output:\n{}", tail.join("\n"))));
    }
    let proof = std::fs::read(out_dir.join("app.proof")).map_err(|e| WalletError::Format(format!("prover finished but app.proof is missing: {e}")))?;
    Ok(ProofOutput { proof, elapsed: started.elapsed(), proof_suite: z0_ledger::DEFAULT_PROOF_SUITE })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_program_that_never_answers_is_stopped() {
        let t = Instant::now();
        let e = output_within(Command::new("sleep").arg("30"), Duration::from_millis(200)).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
        assert!(t.elapsed() < Duration::from_secs(5));
        let out = output_within(Command::new("echo").arg("ok"), Duration::from_secs(10)).unwrap();
        assert_eq!(out.stdout, b"ok\n");
    }

    #[test]
    fn a_cancelled_proof_does_not_wait_for_the_prover() {
        let m = std::sync::Mutex::new(());
        let cancel = AtomicBool::new(false);
        let held = m.lock().unwrap();
        std::thread::scope(|s| {
            let waits = s.spawn(|| lock_unless(&m, &cancel).is_err());
            std::thread::sleep(Duration::from_millis(100));
            assert!(!waits.is_finished());
            cancel.store(true, Ordering::Relaxed);
            assert!(waits.join().unwrap());
        });
        drop(held);
        assert!(lock_unless(&m, &cancel).is_ok());
    }

    #[test]
    fn the_memory_limit_picks_the_largest_shape_that_fits() {
        let peak = |n: usize| PA2_PEAK_BYTES.iter().find(|(k, _)| *k == n).unwrap().1;
        assert_eq!(inputs_within(0), 1);
        assert_eq!(inputs_within(peak(1)), 1);
        assert_eq!(inputs_within(peak(2)), 2);
        assert_eq!(inputs_within(peak(3) - 1), 2);
        assert_eq!(inputs_within(peak(4) - 1), 3);
        assert_eq!(inputs_within(peak(4)), 4);
        assert_eq!(inputs_within(peak(8)), 8);
        assert_eq!(inputs_within(u64::MAX), 8);
        assert!(PA2_PEAK_BYTES.windows(2).all(|w| w[0].0 < w[1].0 && w[0].1 <= w[1].1));
        assert_eq!(PA2_PEAK_BYTES.map(|(n, _)| n), crate::send::INPUT_SHAPES);
        let mut cfg = ProverConfig::default();
        cfg.memory_limit = Some(peak(2));
        assert_eq!(cfg.max_inputs(), crate::send::MAX_MULTI_INPUTS, "no limit for the OpenVM prover");
        cfg.pa2 = Some(Pa2Config {
            exe: "pa2-prover".into(),
            suite: 2,
            kind: "pa2-d2-pqzk".into(),
            keys: "keys".into(),
            manifest_sha3_512: "ab".repeat(64),
            cache: "cache".into(),
        });
        assert_eq!(cfg.max_inputs(), 2);
        let json = serde_json::to_string(&cfg).unwrap();
        assert_eq!(serde_json::from_str::<ProverConfig>(&json).unwrap(), cfg);
    }

    fn pa2_config() -> ProverConfig {
        ProverConfig::pa2(Pa2Config {
            exe: "pa2-prover".into(),
            suite: 2,
            kind: "pa2-d2-pqzk".into(),
            keys: "keys".into(),
            manifest_sha3_512: "ab".repeat(64),
            cache: "cache".into(),
        })
    }

    #[test]
    fn a_machine_short_of_memory_still_combines_notes() {
        let peak = |n: usize| PA2_PEAK_BYTES.iter().find(|(k, _)| *k == n).unwrap().1;
        assert!(peak(TIGHT_INPUTS) - peak(2) < peak(2) / 10, "the tight shape costs about as much as 2 inputs");
        let mut cfg = pa2_config();
        // A configured limit of 1 GB holds every proof at one input, and says why.
        cfg.memory_limit = Some(1_000 << 20);
        assert_eq!(cfg.max_inputs(), 1);
        assert_eq!(cfg.several_inputs(8), 1);
        let why = cfg.merge_blocked().unwrap();
        assert!(why.contains("1.0 GB") && why.contains("1.2 GB") && why.contains("--prover-memory-gib"), "{why}");
        assert!(cfg.memory_warning(1).is_none());
        // Enough for two inputs: merges of two, no warning for them, a warning for eight.
        cfg.memory_limit = Some(peak(2));
        assert_eq!((cfg.several_inputs(8), cfg.several_inputs(2)), (2, 2));
        assert!(cfg.merge_blocked().is_none());
        assert!(cfg.memory_warning(2).is_none());
        let w = cfg.memory_warning(8).unwrap();
        assert!(w.contains("2.3 GB") && w.contains("swap"), "{w}");
        // A memory failure is explained only when memory was short for that shape.
        let e = cfg.explain_failure(WalletError::Format("pa2-prover exited with signal 9".into()), 8).to_string();
        assert!(e.contains("ran out of memory") && e.contains("signal 9"), "{e}");
        assert!(!cfg.explain_failure(WalletError::Format("x".into()), 2).to_string().contains("memory"));
        assert!(!cfg.explain_failure(WalletError::Format("cancelled".into()), 8).to_string().contains("memory"));
        // Without a configured limit the measured budget never stops a merge.
        let mut tight = pa2_config();
        tight.memory_limit = None;
        if tight.max_inputs() < 2 {
            assert_eq!(tight.several_inputs(8), TIGHT_INPUTS);
        }
        assert!(tight.several_inputs(8) >= 2 && tight.merge_blocked().is_none());
        // The OpenVM prover has no shape limits.
        assert_eq!(ProverConfig::default().several_inputs(8), 8);
        assert!(ProverConfig::default().memory_warning(8).is_none());
    }

    #[test]
    fn the_memory_budget_is_at_least_half_the_installed_memory() {
        let info = |total: u64, avail: u64| format!("MemTotal:       {total} kB\nMemFree:          1000 kB\nMemAvailable:   {avail} kB\nSwapTotal:      0 kB\n");
        let gb = 1u64 << 20;
        // 4 GB installed, a browser holds most of it: half the memory counts, 2 GB.
        assert_eq!(memory_from_meminfo(&info(4 * gb, gb / 2)), Some(2 * gb * 1024));
        assert_eq!(inputs_within(memory_from_meminfo(&info(4 * gb, gb / 2)).unwrap()), 4);
        assert_eq!(inputs_within(memory_from_meminfo(&info(2 * gb, gb / 4)).unwrap()), 1);
        // 8 GB installed and mostly free: what is available.
        assert_eq!(memory_from_meminfo(&info(8 * gb, 7 * gb)), Some(7 * gb * 1024));
        assert_eq!(inputs_within(memory_from_meminfo(&info(8 * gb, gb)).unwrap()), 8);
        assert_eq!(memory_from_meminfo("MemTotal: 2048 kB\n"), Some(1024 * 1024));
        assert_eq!(memory_from_meminfo("MemAvailable: 1024 kB\n"), Some(1024 * 1024));
        assert_eq!(memory_from_meminfo("nothing here"), None);
        assert_eq!(meminfo_field("MemAvailableX: 5 kB\nMemAvailable: 7 kB", "MemAvailable"), Some(7 * 1024));
        assert_eq!(peak_bytes(5), PA2_PEAK_BYTES[4].1);
        assert_eq!(peak_bytes(9), PA2_PEAK_BYTES[5].1);
    }

    #[test]
    fn log_lines_lose_colours() {
        assert_eq!(strip_ansi("\u{1b}[2m12:00\u{1b}[0m \u{1b}[32m INFO\u{1b}[0m prove_segment{idx=3}"), "12:00  INFO prove_segment{idx=3}");
        assert_eq!(strip_ansi("plain"), "plain");
    }

    #[test]
    fn config_checks_and_defaults() {
        let c: ProverConfig = serde_json::from_str("{}").unwrap();
        assert!(!c.is_configured());
        assert_eq!((c.log_stacked_height, c.segment_max_memory, c.nice), (20, 1 << 30, Some(10)));
        assert!(c.check().is_err());
        let c = ProverConfig::new("/nonexistent/p".into(), "/nonexistent/t".into(), "/nonexistent/v".into());
        assert!(c.is_configured());
        assert!(c.check().unwrap_err().to_string().contains("prover not found"));
    }

    /// A fake "prover" (a shell script) exercises the process handling: the input file is
    /// private, app.proof is read back, failures report the log, cancel kills it, and the work
    /// directory is removed every time.
    #[cfg(unix)]
    #[test]
    fn runs_an_external_prover() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("z0-wallet-prover-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let script = |name: &str, body: &str| {
            let p = d.join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        // $3 = input.json, $6 = out dir.
        let ok = script("ok.sh", "test \"$(ls -l \"$3\" | cut -c1-10)\" = -rw------- || exit 3\necho segment 1 >&2\nmkdir -p \"$6\" && cp \"$3\" \"$6/app.proof\"");
        let fail = script("fail.sh", "echo boom >&2; exit 2");
        let slow = script("slow.sh", "sleep 30");
        let (toml, vmexe) = (script("t", ""), script("v", ""));
        let work = d.join("work");
        std::fs::create_dir_all(&work).unwrap();
        let cfg = |p: &Path| ProverConfig { work_dir: Some(work.clone()), nice: None, ..ProverConfig::new(p.into(), toml.clone(), vmexe.clone()) };
        let no = AtomicBool::new(false);
        let out = prove(&cfg(&ok), b"{\"input\":[\"0x01ab\"]}", &mut |_| {}, &no).unwrap();
        assert_eq!(out.proof, b"{\"input\":[\"0x01ab\"]}");
        let e = prove(&cfg(&fail), b"x", &mut |_| {}, &no).unwrap_err().to_string();
        assert!(e.contains("boom"), "{e}");
        let cancel = AtomicBool::new(false);
        let mut calls = 0;
        let e = prove(&cfg(&slow), b"x", &mut |_| {
            calls += 1;
            cancel.store(true, Ordering::Relaxed);
        }, &cancel)
        .unwrap_err()
        .to_string();
        assert!(e.contains("cancelled") && calls >= 1, "{e}");
        assert_eq!(std::fs::read_dir(&work).unwrap().count(), 0, "work directories removed");
        // With nice.
        let mut c = cfg(&ok);
        c.nice = Some(5);
        assert!(prove(&c, b"y", &mut |_| {}, &no).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn old_settings_keep_the_openvm_prover() {
        // a settings file from before the pa2 backend
        let c: ProverConfig = serde_json::from_str(r#"{"prover":"/p","openvm_toml":"/t","vmexe":"/v"}"#).unwrap();
        assert!(c.pa2.is_none());
        assert_eq!(c.proof_suite(), 1);
        assert!(!serde_json::to_string(&c).unwrap().contains("pa2"), "unchanged serialization");
        let p = Pa2Config { exe: "/x".into(), suite: 2, kind: "pa2-v1".into(), keys: "/k".into(), manifest_sha3_512: "ab".repeat(64), cache: "/c".into() };
        let c = ProverConfig::pa2(p.clone());
        assert!(c.is_configured());
        assert_eq!(c.proof_suite(), 2);
        let back: ProverConfig = serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();
        assert_eq!(back, c);
        assert!(c.check().unwrap_err().to_string().contains("pa2-prover not found"));
    }

    #[test]
    fn payment_air_kinds_are_the_nodes_to_name() {
        for k in ["pa2-v1", "pa2-d2", "pa2-d2-pqzk", "pa2-main2"] {
            assert!(is_pa2_kind(k), "{k}");
        }
        for k in ["", "pa2-", "openvm", "pa2", "pa2-D2", "pa2-d2 --device gpu", "groth16"] {
            assert!(!is_pa2_kind(k), "{k}");
        }
        // `check` accepts a kind this wallet has never heard of (it fails later, on the missing
        // executable): a new suite kind needs no wallet change.
        let c = ProverConfig::pa2(Pa2Config { exe: "/x".into(), suite: 3, kind: "pa2-d2-pqzk".into(), keys: "/k".into(), manifest_sha3_512: "ab".repeat(64), cache: "/c".into() });
        assert!(c.check().unwrap_err().to_string().contains("pa2-prover not found"));
        let bad = ProverConfig::pa2(Pa2Config { kind: "openvm".into(), ..c.pa2.clone().unwrap() });
        assert!(bad.check().is_err());
    }

    #[test]
    fn unset_payment_air_options_come_from_the_node() {
        let (m2, m3, m4) = ("ab".repeat(64), "cd".repeat(64), "ef".repeat(64));
        let mut node = Suites(serde_json::json!({"next_height": 9, "suites": [
            {"suite": 1, "kind": "openvm", "active_next": true},
            {"suite": 2, "kind": "pa2-v1", "manifest_sha3_512": m2, "params_id": "p1", "active_next": true},
            {"suite": 3, "kind": "pa2-d2-pqzk", "manifest_sha3_512": m3, "params_id": "pq128-zk", "active_next": true},
            {"suite": 4, "kind": "pa2-next", "manifest_sha3_512": m4, "params_id": "x", "active_next": false}
        ]}));
        let base = Pa2Options { exe: "/opt/pa2-prover".into(), keys: "/keys/suite".into(), ..Pa2Options::default() };
        assert!(base.needs_node());
        // Nothing named: the newest suite the node accepts next (not the one still to activate).
        let c = base.resolve(&mut node).unwrap();
        assert_eq!((c.suite, c.kind.as_str(), c.manifest_sha3_512.as_str()), (3, "pa2-d2-pqzk", m3.as_str()));
        assert_eq!(c.cache, PathBuf::from("/keys/pa2-cache"));
        // A kind named: the newest active suite of that kind.
        let c = Pa2Options { kind: Some("pa2-v1".into()), ..base.clone() }.resolve(&mut node).unwrap();
        assert_eq!((c.suite, c.manifest_sha3_512.as_str()), (2, m2.as_str()));
        // A suite named: that one, even before it is active (the check before proving refuses it).
        let c = Pa2Options { suite: Some(4), cache: Some("/c".into()), ..base.clone() }.resolve(&mut node).unwrap();
        assert_eq!((c.suite, c.kind.as_str(), c.cache), (4, "pa2-next", PathBuf::from("/c")));
        assert!(Pa2Options { suite: Some(9), ..base.clone() }.resolve(&mut node).unwrap_err().to_string().contains("no payment suite 9"));
        // An operator's own manifest pin is kept (and compared with the node before proving).
        let own = Pa2Options { manifest_sha3_512: Some("12".repeat(64)), ..base.clone() }.resolve(&mut node).unwrap();
        assert_eq!((own.suite, own.manifest_sha3_512), (3, "12".repeat(64)));
        // Everything named: the node is not asked.
        struct Never;
        impl crate::NodeRpc for Never {
            fn call(&mut self, m: &str, _: serde_json::Value) -> Result<serde_json::Value, WalletError> {
                panic!("asked the node for {m}")
            }
        }
        let all = Pa2Options { suite: Some(2), kind: Some("pa2-v1".into()), manifest_sha3_512: Some(m2.clone()), ..base.clone() };
        assert!(!all.needs_node());
        assert_eq!(all.resolve(&mut Never).unwrap().suite, 2);
        // A node with only the OpenVM suite.
        let mut old = Suites(serde_json::json!({"next_height": 9, "suites": [{"suite": 1, "kind": "openvm", "active_next": true}]}));
        assert!(base.resolve(&mut old).unwrap_err().to_string().contains("no payment-air suite"));
    }

    #[test]
    fn transport_input_framing() {
        assert_eq!(&*transport_bytes(b"{\"input\":[\"0x01abcd\"]}").unwrap(), &[0xab, 0xcd]);
        assert!(transport_bytes(b"{\"input\":[\"0x02abcd\"]}").is_err());
        assert!(transport_bytes(b"{\"input\":[\"0x01abc\"]}").is_err());
    }

    struct Suites(serde_json::Value);
    impl crate::NodeRpc for Suites {
        fn call(&mut self, method: &str, _: serde_json::Value) -> Result<serde_json::Value, WalletError> {
            assert_eq!(method, "getpaymentsuites");
            Ok(self.0.clone())
        }
    }

    #[test]
    fn the_wallet_follows_a_payment_suite_fork() {
        let (m2, m3) = ("aa".repeat(64), "bb".repeat(64));
        let pa = |suite: u16, kind: &str, m: &str| Pa2Config { exe: "/x".into(), suite, kind: kind.into(), keys: "/k".into(), manifest_sha3_512: m.into(), cache: "/c".into() };
        let node = |a2: bool, a3: bool| {
            Suites(serde_json::json!({"suites": [
                {"suite": 2, "kind": "pa2-d2-pqzk", "manifest_sha3_512": m2, "active_next": a2},
                {"suite": 3, "kind": "pa2-d2g-pqzk", "manifest_sha3_512": m3, "active_next": a3}
            ]}))
        };
        let run = |a2: bool, a3: bool| {
            let mut cfg = ProverConfig::pa2(pa(2, "pa2-d2-pqzk", &m2));
            let mut alt = Some(pa(3, "pa2-d2g-pqzk", &m3));
            follow_node(&mut cfg, &mut alt, &mut node(a2, a3)).unwrap();
            (cfg.pa2.unwrap().suite, alt.unwrap().suite)
        };
        assert_eq!(run(true, false), (2, 3), "before the fork");
        assert_eq!(run(true, true), (3, 2), "both accepted: the new one");
        assert_eq!(run(false, true), (3, 2), "after retirement");
        assert_eq!(run(false, false), (2, 3), "neither: unchanged");
        let mut cfg = ProverConfig::pa2(pa(2, "pa2-d2-pqzk", &m2));
        let mut alt = Some(pa(3, "pa2-d2g-pqzk", &"cc".repeat(64)));
        follow_node(&mut cfg, &mut alt, &mut node(true, true)).unwrap();
        assert_eq!(cfg.pa2.unwrap().suite, 2, "other keys than the node pins");
    }

    #[test]
    fn the_wallet_follows_two_payment_suite_forks_in_turn() {
        let m = |suite: u16| format!("{suite:02x}").repeat(64);
        let pa = |suite: u16| Pa2Config { exe: "/x".into(), suite, kind: "pa2-d2g-pqzk".into(), keys: "/k".into(), manifest_sha3_512: m(suite), cache: format!("/c{suite}").into() };
        let node = |active: [bool; 3]| {
            let suites: Vec<_> = [2u16, 3, 4].iter().zip(active).map(|(s, a)| serde_json::json!({"suite": s, "kind": "pa2-d2g-pqzk", "manifest_sha3_512": m(*s), "active_next": a})).collect();
            Suites(serde_json::json!({ "suites": suites }))
        };
        let run = |active: [bool; 3]| {
            let mut cfg = ProverConfig::pa2(pa(2));
            let mut alts = vec![pa(3), pa(4)];
            follow_node_among(&mut cfg, &mut alts, &mut node(active)).unwrap();
            let mut rest: Vec<u16> = alts.iter().map(|a| a.suite).collect();
            rest.sort();
            (cfg.pa2.unwrap().suite, rest)
        };
        assert_eq!(run([true, false, false]), (2, vec![3, 4]), "before the first fork");
        assert_eq!(run([false, true, false]), (3, vec![2, 4]), "between the forks");
        assert_eq!(run([false, true, true]), (4, vec![2, 3]), "both forks accepted: the newest");
        assert_eq!(run([false, false, true]), (4, vec![2, 3]), "after the second retirement");
        assert_eq!(run([false, false, false]), (2, vec![3, 4]), "none: unchanged");
        // The configured suite keeps its place while the node accepts it and nothing newer.
        let mut cfg = ProverConfig::pa2(pa(4));
        let mut alts = vec![pa(2), pa(3)];
        follow_node_among(&mut cfg, &mut alts, &mut node([true, true, true])).unwrap();
        assert_eq!(cfg.pa2.unwrap().suite, 4);
    }

    #[test]
    fn the_shapes_come_from_the_key_package() {
        let d = std::env::temp_dir().join(format!("z0-key-shapes-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let digest = "ab".repeat(64);
        std::fs::write(d.join("manifest.txt"), format!("maturity 20160\nnote 3\n1 2 {digest} vk_1x2.bin\n8 2 {digest} vk_8x2.bin\n1 8 {digest} vk_1x8.bin\n")).unwrap();
        assert_eq!(key_shapes(&d).unwrap(), vec![(1, 2), (8, 2), (1, 8)]);
        let cfg = ProverConfig::pa2(Pa2Config { exe: "/x".into(), suite: 4, kind: "pa2-d2g-pqzk".into(), keys: d.clone(), manifest_sha3_512: digest, cache: "/c".into() });
        assert_eq!(cfg.shapes(), vec![(1, 2), (8, 2), (1, 8)]);
        assert!(ProverConfig::default().shapes().contains(&(2, 8)), "the OpenVM prover takes every shape");
        std::fs::remove_dir_all(&d).unwrap();
        assert!(key_shapes(&d).is_err());
    }

    #[test]
    fn suite_must_match_the_node() {
        let d = "cd".repeat(64);
        let cfg = ProverConfig::pa2(Pa2Config { exe: "/x".into(), suite: 2, kind: "pa2-v1".into(), keys: "/k".into(), manifest_sha3_512: d.to_uppercase(), cache: "/c".into() });
        let node = |kind: &str, digest: &str, active: bool| {
            Suites(serde_json::json!({"next_height": 9, "suites": [
                {"suite": 1, "kind": "openvm", "active_next": false},
                {"suite": 2, "kind": kind, "manifest_sha3_512": digest, "active_next": active}
            ]}))
        };
        // everything matches up to the prover build (/x does not exist)
        assert!(check_suite(&cfg, &mut node("pa2-v1", &d, true)).unwrap_err().to_string().contains("params_id"));
        assert!(check_suite(&cfg, &mut node("pa2-d2", &d, true)).unwrap_err().to_string().contains("kind"));
        assert!(check_suite(&cfg, &mut node("pa2-v1", &"ef".repeat(64), true)).unwrap_err().to_string().contains("manifest"));
        assert!(check_suite(&cfg, &mut node("pa2-v1", &d, false)).unwrap_err().to_string().contains("not active"));
        let other = ProverConfig::pa2(Pa2Config { suite: 3, ..cfg.pa2.clone().unwrap() });
        assert!(check_suite(&other, &mut node("pa2-v1", &d, true)).unwrap_err().to_string().contains("no payment suite 3"));
        assert!(check_suite(&ProverConfig::default(), &mut node("x", "y", false)).is_ok(), "OpenVM: nothing to check");
    }

    /// A fake `pa2-prover serve` (a shell script speaking the stdin/stdout protocol): gets the
    /// raw bytes over the pipe, answers with JSON lines; one server serves several
    /// proofs; errors come from its `{"error": ..}` line.
    #[cfg(unix)]
    #[test]
    fn runs_a_pa2_prover() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("z0-pa2-fake-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("keys")).unwrap();
        std::fs::write(d.join("keys/manifest.txt"), "").unwrap();
        let script = |name: &str, body: &str| {
            let p = d.join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let info = |backend: &str, z: bool| {
            let j = format!("\"backend\":\"{backend}\",\"zeroize_on_free\":{z},\"params_id\":\"p1\"");
            format!("if [ \"$1\" = info ]; then echo '{{{j}}}'; exit 0; fi\ntest \"$1\" = serve || exit 2\necho $$ >> \"$0.starts\"\necho \"$*\" > \"$0.args\"\necho '{{\"ready\":true,{j}}}'")
        };
        // each request: the proof is the input itself
        let ok = script("ok.sh", &format!("{}\nwhile read -r cmd hex; do if [ \"$cmd\" = warm ]; then echo \"$hex\" >> \"$0.warm\"; echo \"{{\\\"warm\\\":\\\"$hex\\\"}}\"; continue; fi; echo '{{\"phase\":\"prove\",\"elapsed_s\":0.1}}'; echo \"{{\\\"proof\\\":\\\"$hex\\\"}}\"; done", info("cpu", false)));
        let fail = script("fail.sh", &format!("{}\nwhile read -r cmd hex; do echo '{{\"error\":\"shape 3x3 is not in the pinned manifest\"}}'; done", info("cuda", true)));
        let unsafe_gpu = script("unsafe.sh", &format!("{}\nwhile read -r cmd hex; do touch \"$0.ran\"; done", info("cuda", false)));
        let work = d.join("work");
        std::fs::create_dir_all(&work).unwrap();
        let cfg = |p: &Path| ProverConfig {
            work_dir: Some(work.clone()),
            nice: None,
            ..ProverConfig::pa2(Pa2Config { exe: p.into(), suite: 2, kind: "pa2-v1".into(), keys: d.join("keys"), manifest_sha3_512: "ab".repeat(64), cache: d.join("cache") })
        };
        let starts = |p: &Path| std::fs::read_to_string(p.with_extension("sh.starts")).map_or(0, |s| s.lines().count());
        let no = AtomicBool::new(false);
        let out = prove(&cfg(&ok), b"{\"input\":[\"0x01abcd\"]}", &mut |_| {}, &no).unwrap();
        assert_eq!(out.proof, vec![0xab, 0xcd], "the prover gets the raw bytes");
        assert_eq!(out.proof_suite, 2);
        let out = prove(&cfg(&ok), b"{\"input\":[\"0x01ef\"]}", &mut |_| {}, &no).unwrap();
        assert_eq!(out.proof, vec![0xef]);
        assert_eq!(starts(&ok), 1, "one server for the session");
        let e = prove(&cfg(&fail), b"{\"input\":[\"0x01ab\"]}", &mut |_| {}, &no).unwrap_err().to_string();
        assert!(e.contains("not in the pinned manifest"), "{e}");
        let e = prove(&cfg(&fail), b"{\"input\":[\"0x01ab\"]}", &mut |_| {}, &no).unwrap_err().to_string();
        assert!(e.contains("not in the pinned manifest"), "{e}");
        assert_eq!(starts(&fail), 1, "a failed proof keeps the server");
        // back to the first configuration: a new server; stopping ends the session
        prove(&cfg(&ok), b"{\"input\":[\"0x01ab\"]}", &mut |_| {}, &no).unwrap();
        assert_eq!(starts(&ok), 2);
        stop_pa2_server();
        prove(&cfg(&ok), b"{\"input\":[\"0x01ab\"]}", &mut |_| {}, &no).unwrap();
        assert_eq!(starts(&ok), 3);
        let args = || std::fs::read_to_string(ok.with_extension("sh.args")).unwrap();
        assert!(!args().contains("--device"), "no device set: the prover's default (auto)");
        // the device choice goes to the server, and a different one restarts it
        let on_cpu = ProverConfig { device: Some("cpu".into()), ..cfg(&ok) };
        prove(&on_cpu, b"{\"input\":[\"0x01ab\"]}", &mut |_| {}, &no).unwrap();
        assert!(args().contains("--device cpu"), "{}", args());
        assert_eq!(starts(&ok), 4);
        let bad = ProverConfig { device: Some("xpu".into()), ..cfg(&ok) };
        assert!(prove(&bad, b"{\"input\":[\"0x01ab\"]}", &mut |_| {}, &no).unwrap_err().to_string().contains("auto, gpu or cpu"));
        // a CUDA build without zeroize-on-free never gets the witness
        let e = prove(&cfg(&unsafe_gpu), b"{\"input\":[\"0x01ab\"]}", &mut |_| {}, &no).unwrap_err().to_string();
        assert!(e.contains("does not zero freed device memory"), "{e}");
        std::thread::sleep(Duration::from_millis(200));
        assert!(!unsafe_gpu.with_extension("sh.ran").exists(), "no request reached the unsafe build");
        stop_pa2_server();
        // started in the background: the next proof uses that server
        let before = starts(&ok);
        warm_pa2_server(&cfg(&ok), 2);
        let t = Instant::now();
        while starts(&ok) == before && t.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(starts(&ok), before + 1);
        assert_eq!(prove(&cfg(&ok), b"{\"input\":[\"0x01ab\"]}", &mut |_| {}, &no).unwrap().proof, vec![0xab], "the warm answers are not taken for the proof");
        let warmed = || std::fs::read_to_string(ok.with_extension("sh.warm")).unwrap_or_default();
        assert_eq!(warmed(), "1x2\n2x2\n");
        warm_pa2_server(&cfg(&ok), 2);
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(starts(&ok), before + 1);
        assert_eq!(warmed(), "1x2\n2x2\n", "each shape once");
        stop_pa2_server();
        assert!(std::fs::read_dir(&work).unwrap().count() == 0, "nothing written to the work directory");
        // params_id from the node: the suite check compares it with the prover's
        let node = |params: Option<&str>| {
            let mut s = serde_json::json!({"suite": 2, "kind": "pa2-v1", "manifest_sha3_512": "ab".repeat(64), "active_next": true});
            if let Some(p) = params {
                s["params_id"] = serde_json::json!(p);
            }
            Suites(serde_json::json!({"next_height": 1, "suites": [s]}))
        };
        assert!(check_suite(&cfg(&ok), &mut node(Some("p1"))).is_ok());
        assert!(check_suite(&cfg(&ok), &mut node(Some("pq128-zk"))).unwrap_err().to_string().contains("uses pq128-zk"));
        assert!(check_suite(&cfg(&ok), &mut node(None)).unwrap_err().to_string().contains("params_id"));
        assert!(check_suite(&cfg(&unsafe_gpu), &mut node(Some("p1"))).unwrap_err().to_string().contains("does not zero freed device memory"));
        assert_eq!(std::fs::read_dir(&work).unwrap().count(), 0, "work directories removed");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A CUDA server that dies during a proof or before it is ready: under device `auto` the
    /// same input is proved by a CPU server (`--device cpu`), and later proofs go there too; with
    /// device `gpu` the failure is the proof's.
    #[cfg(unix)]
    #[test]
    fn a_dying_gpu_prover_falls_back_to_the_cpu() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("z0-pa2-gpu-fall-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("keys")).unwrap();
        std::fs::write(d.join("keys/manifest.txt"), "").unwrap();
        // serves on the CPU with --device cpu; otherwise on the "GPU", which dies as `gpu_dies` says
        let script = |name: &str, gpu_dies: &str| {
            let p = d.join(name);
            let body = format!(
                r#"#!/bin/sh
if [ "$1" = info ]; then echo '{{"backend":"cuda","zeroize_on_free":true,"params_id":"p1"}}'; exit 0; fi
echo "$*" >> "$0.args"
case "$*" in *"--device cpu"*) b=cpu ;; *) b=cuda ;; esac
if [ $b = cuda ] && [ {gpu_dies} = early ]; then exit 3; fi
echo "{{\"ready\":true,\"backend\":\"$b\",\"zeroize_on_free\":true,\"params_id\":\"p1\"}}"
while read -r cmd hex; do
  echo '{{"phase":"prove","elapsed_s":0.1}}'
  if [ $b = cuda ]; then exit 4; fi
  echo "{{\"proof\":\"$hex\"}}"
done
"#
            );
            std::fs::write(&p, body).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let cfg = |p: &Path, device: Option<&str>| ProverConfig {
            nice: None,
            device: device.map(String::from),
            ..ProverConfig::pa2(Pa2Config { exe: p.into(), suite: 2, kind: "pa2-d2n-pqzk".into(), keys: d.join("keys"), manifest_sha3_512: "ab".repeat(64), cache: d.join("cache") })
        };
        let args = |p: &Path| std::fs::read_to_string(p.with_extension("sh.args")).unwrap_or_default().lines().map(String::from).collect::<Vec<_>>();
        let no = AtomicBool::new(false);

        // all scripts first: a script still open for writing while another test forks is busy
        let (mid, only, early, early_gpu) = (script("mid.sh", "late"), script("only.sh", "late"), script("early.sh", "early"), script("early-gpu.sh", "early"));
        let refusing = d.join("refusing.sh");
        std::fs::write(&refusing, "#!/bin/sh\nif [ \"$1\" = info ]; then echo '{\"backend\":\"cuda\",\"zeroize_on_free\":true,\"params_id\":\"p1\"}'; exit 0; fi\necho \"$*\" >> \"$0.args\"\necho '{\"ready\":true,\"backend\":\"cuda\",\"zeroize_on_free\":true,\"params_id\":\"p1\"}'\nwhile read -r cmd hex; do echo '{\"error\":\"shape 9x9 is not in the pinned manifest\"}'; done\n").unwrap();
        std::fs::set_permissions(&refusing, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::thread::sleep(Duration::from_millis(300));

        // dies during the proof
        let mut held = None;
        let mut lines = Vec::new();
        let proof = |held: &mut Option<Pa2Server>, c: &ProverConfig, b: u8, lines: &mut Vec<String>| {
            let p = c.pa2.clone().unwrap();
            prove_local(held, c, &p, Zeroizing::new(vec![b]), &mut |e| lines.push(e.last_line.clone()), &no, Instant::now())
        };
        assert_eq!(proof(&mut held, &cfg(&mid, None), 0xab, &mut lines).unwrap(), vec![0xab], "the CPU proves the same input");
        assert!(lines.iter().any(|l| l.contains("graphics card failed")), "{lines:?}");
        let a = args(&mid);
        assert_eq!(a.len(), 2, "{a:?}");
        assert!(!a[0].contains("--device") && a[1].contains("--device cpu"), "{a:?}");
        assert_eq!(held.as_ref().map(|s| s.backend.as_str()), Some("cpu"));
        assert_eq!(proof(&mut held, &cfg(&mid, None), 0xcd, &mut lines).unwrap(), vec![0xcd]);
        drop(held.take());
        assert_eq!(proof(&mut held, &cfg(&mid, Some("auto")), 0xef, &mut lines).unwrap(), vec![0xef]);
        assert!(args(&mid)[2].contains("--device cpu"), "the session stays on the CPU: {:?}", args(&mid));
        drop(held.take());

        // device gpu: no retry
        let e = proof(&mut held, &cfg(&only, Some("gpu")), 0xab, &mut lines).unwrap_err().to_string();
        assert!(e.contains("exited during the proof"), "{e}");
        assert!(held.is_none());
        assert_eq!(args(&only).len(), 1, "no CPU server under --device gpu");

        // dies before it is ready
        assert_eq!(proof(&mut held, &cfg(&early, None), 0x12, &mut lines).unwrap(), vec![0x12]);
        let a = args(&early);
        assert!(a.len() == 2 && a[1].contains("--device cpu"), "{a:?}");
        drop(held.take());
        let e = proof(&mut held, &cfg(&early_gpu, Some("gpu")), 0x12, &mut lines).unwrap_err().to_string();
        assert!(e.contains("exited before it was ready"), "{e}");

        // a proof error of a working GPU server is the proof's, and the GPU stays in use
        let e = proof(&mut held, &cfg(&refusing, None), 0x12, &mut lines).unwrap_err().to_string();
        assert!(e.contains("not in the pinned manifest"), "{e}");
        assert!(!gpu_failed(&refusing));
        assert_eq!(args(&refusing).len(), 1);
        drop(held);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The fastest build beside the configured prover that the CPU runs and that reports the
    /// same parameters serves; otherwise the next one, and last the configured one.
    #[cfg(unix)]
    #[test]
    fn the_avx2_twin_serves_when_the_cpu_has_it() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("z0-pa2-twin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("keys")).unwrap();
        std::fs::write(d.join("keys/manifest.txt"), "").unwrap();
        let script = |name: &str, params: &str| {
            let j = format!("\"backend\":\"cpu\",\"zeroize_on_free\":false,\"params_id\":\"{params}\"");
            let p = d.join(name);
            let body = format!("#!/bin/sh\nif [ \"$1\" = info ]; then echo '{{{j}}}'; exit 0; fi\nbasename \"$0\" >> \"$(dirname \"$0\")/started\"\necho '{{\"ready\":true,{j}}}'\nwhile read -r cmd hex; do echo \"{{\\\"proof\\\":\\\"$hex\\\"}}\"; done\n");
            std::fs::write(&p, body).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let exe = script("pa2-prover", "p1");
        let cfg = ProverConfig {
            nice: None,
            ..ProverConfig::pa2(Pa2Config { exe, suite: 2, kind: "pa2-v1".into(), keys: d.join("keys"), manifest_sha3_512: "ab".repeat(64), cache: d.join("cache") })
        };
        let p = cfg.pa2.clone().unwrap();
        let no = AtomicBool::new(false);
        let run = || {
            let mut s = start_pa2_server(&cfg, &p, &mut |_| {}, &no, Instant::now()).unwrap();
            assert_eq!(request_proof(&mut s, Zeroizing::new(vec![0xab]), None, &mut |_| {}, &no, Instant::now()).unwrap(), vec![0xab]);
            std::fs::read_to_string(d.join("started")).unwrap().lines().last().unwrap().to_string()
        };
        assert_eq!(run(), "pa2-prover");
        script("pa2-prover-avx2", "p1");
        let avx2 = cfg!(target_arch = "x86_64") && fast_twin(&p.exe).is_some();
        assert_eq!(run(), if avx2 { "pa2-prover-avx2" } else { "pa2-prover" });
        script("pa2-prover-avx2", "p2-other");
        assert_eq!(run(), "pa2-prover", "a twin of other parameters never gets the witness");
        script("pa2-prover-avx2", "p1");
        script("pa2-prover-avx512", "p1");
        let best = |exe: &Path| fast_twin(exe).map_or("pa2-prover".to_string(), |t| t.file_name().unwrap().to_string_lossy().into_owned());
        assert_eq!(run(), best(&p.exe));
        script("pa2-prover-avx512", "p2-other");
        assert_eq!(run(), if avx2 { "pa2-prover-avx2" } else { "pa2-prover" }, "the next build serves when the fastest is of other parameters");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn shipped_proving_keys_seed_the_cache() {
        let d = std::env::temp_dir().join(format!("z0-pa2-seed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (from, to) = (d.join("keys/cache"), d.join("cache"));
        std::fs::create_dir_all(&from).unwrap();
        std::fs::create_dir_all(&to).unwrap();
        for (name, bytes) in [("pk2_1x2.bin", "a"), ("pk2_1x2.sha3", "s"), ("pk2_2x2.bin", "b"), ("pk2_4x2.bin", "new"), ("pk2_4x2.sha3", "n"), ("notes.txt", "x")] {
            std::fs::write(from.join(name), bytes).unwrap();
        }
        std::fs::write(to.join("pk2_4x2.bin"), "own").unwrap();
        assert_eq!(seed_cache(&from, &to), 1);
        let read = |n: &str| std::fs::read_to_string(to.join(n)).ok();
        assert_eq!((read("pk2_1x2.bin"), read("pk2_1x2.sha3")), (Some("a".into()), Some("s".into())));
        assert_eq!(read("pk2_2x2.bin"), None, "no digest file, not copied");
        assert_eq!(read("pk2_4x2.bin").as_deref(), Some("own"), "a key already there is the prover's business");
        assert_eq!(read("notes.txt"), None);
        assert_eq!(std::fs::read_dir(&to).unwrap().count(), 3);
        assert_eq!(seed_cache(&from, &to), 0);
        assert_eq!(seed_cache(&d.join("none"), &to), 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Seats of the wallet server: a remote prover over TCP speaks the lines of the local one;
    /// when it fails, is too slow, cannot be reached or proves other parameters, the local
    /// prover proves instead. Local seats have a server each.
    #[cfg(unix)]
    #[test]
    fn seats_prove_remotely_and_fall_back() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::AtomicUsize;
        use std::sync::Arc;
        let d = std::env::temp_dir().join(format!("z0-pa2-seats-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("keys")).unwrap();
        std::fs::write(d.join("keys/manifest.txt"), "").unwrap();
        let exe = d.join("ok.sh");
        let j = "\"backend\":\"cpu\",\"zeroize_on_free\":false,\"params_id\":\"p1\"";
        std::fs::write(&exe, format!("#!/bin/sh\nif [ \"$1\" = info ]; then echo '{{{j}}}'; exit 0; fi\necho $$ >> \"$0.starts\"\necho '{{\"ready\":true,{j}}}'\nwhile read -r cmd hex; do echo \"{{\\\"proof\\\":\\\"$hex\\\"}}\"; done\n")).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        let starts = || std::fs::read_to_string(exe.with_extension("sh.starts")).map_or(0, |s| s.lines().count());
        let cfg = ProverConfig {
            work_dir: Some(d.join("work")),
            nice: None,
            ..ProverConfig::pa2(Pa2Config { exe: exe.clone(), suite: 2, kind: "pa2-v1".into(), keys: d.join("keys"), manifest_sha3_512: "ab".repeat(64), cache: d.join("cache") })
        };
        // A remote prover: its proof is `ee` and the input. `mode` 1: it answers with an error,
        // 2: it does not answer.
        let remote = |params: &'static str| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap().to_string();
            let (mode, connections, asked) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
            let (m, c, a) = (mode.clone(), connections.clone(), asked.clone());
            std::thread::spawn(move || {
                for stream in listener.incoming().map_while(Result::ok) {
                    c.fetch_add(1, Ordering::SeqCst);
                    let (m, a) = (m.clone(), a.clone());
                    std::thread::spawn(move || {
                        let mut out = stream.try_clone().unwrap();
                        writeln!(out, "{{\"ready\":true,\"backend\":\"cpu\",\"zeroize_on_free\":false,\"params_id\":\"{params}\"}}").unwrap();
                        for line in BufReader::new(stream).lines().map_while(Result::ok) {
                            a.fetch_add(1, Ordering::SeqCst);
                            let hex = line.strip_prefix("prove ").unwrap();
                            let _ = match m.load(Ordering::SeqCst) {
                                0 => writeln!(out, "{{\"phase\":\"prove\"}}\n{{\"proof\":\"ee{hex}\"}}"),
                                1 => writeln!(out, "{{\"error\":\"no such shape\"}}"),
                                _ => Ok(()),
                            };
                        }
                    });
                }
            });
            (address, mode, connections, asked)
        };
        let no = AtomicBool::new(false);
        let slot = crate::prover_slot::ProverSlot::none();
        let limit = Duration::from_secs(1);
        let input = b"{\"input\":[\"0x01abcd\"]}";
        let (address, mode, connections, asked) = remote("p1");
        let seats = Pa2Seat::seats(&cfg, 1, std::slice::from_ref(&address), limit, &slot).unwrap();
        assert_eq!(seats.len(), 1);
        assert!(!seats[0].is_local());
        for _ in 0..2 {
            let out = seats[0].prove(input, &mut |_| {}, &no).unwrap();
            assert_eq!((out.proof, out.proof_suite), (vec![0xee, 0xab, 0xcd], 2), "the remote prover's proof");
        }
        assert_eq!((connections.load(Ordering::SeqCst), starts()), (1, 0), "one connection for both, no local server");
        // An error from the remote prover: the local one proves, and the next proof asks the
        // remote one again over a new connection.
        mode.store(1, Ordering::SeqCst);
        assert_eq!(seats[0].prove(input, &mut |_| {}, &no).unwrap().proof, vec![0xab, 0xcd]);
        assert_eq!(starts(), 1);
        mode.store(0, Ordering::SeqCst);
        assert_eq!(seats[0].prove(input, &mut |_| {}, &no).unwrap().proof, vec![0xee, 0xab, 0xcd]);
        assert_eq!(connections.load(Ordering::SeqCst), 2);
        // No answer within the limit.
        mode.store(2, Ordering::SeqCst);
        let t = Instant::now();
        assert_eq!(seats[0].prove(input, &mut |_| {}, &no).unwrap().proof, vec![0xab, 0xcd]);
        assert!(t.elapsed() >= limit && t.elapsed() < Duration::from_secs(20), "{:?}", t.elapsed());
        assert_eq!(starts(), 1, "the local server is kept between fallbacks");
        // A remote prover of other parameters gets no witness.
        let (other, _, _, other_asked) = remote("p2");
        let seats = Pa2Seat::seats(&cfg, 1, &[other], limit, &slot).unwrap();
        assert_eq!(seats[0].prove(input, &mut |_| {}, &no).unwrap().proof, vec![0xab, 0xcd]);
        assert_eq!(other_asked.load(Ordering::SeqCst), 0);
        // Nobody listens.
        let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().to_string();
        let seats = Pa2Seat::seats(&cfg, 1, &[gone], limit, &slot).unwrap();
        assert_eq!(seats[0].prove(input, &mut |_| {}, &no).unwrap().proof, vec![0xab, 0xcd]);
        // A cancelled proof does not fall back.
        mode.store(2, Ordering::SeqCst);
        let seats = Pa2Seat::seats(&cfg, 1, std::slice::from_ref(&address), Duration::from_secs(60), &slot).unwrap();
        let before = asked.load(Ordering::SeqCst);
        let yes = AtomicBool::new(true);
        assert!(seats[0].prove(input, &mut |_| {}, &yes).unwrap_err().to_string().contains("cancelled"));
        assert!(asked.load(Ordering::SeqCst) <= before + 1);
        // Local seats: a server each; more seats than addresses are local.
        let before = starts();
        let seats = Pa2Seat::seats(&cfg, 3, std::slice::from_ref(&address), limit, &slot).unwrap();
        assert_eq!(seats.iter().map(|s| s.is_local()).collect::<Vec<_>>(), [false, true, true]);
        for seat in &seats[1..] {
            assert_eq!(seat.prove(input, &mut |_| {}, &no).unwrap().proof, vec![0xab, 0xcd]);
            assert_eq!(seat.prove(input, &mut |_| {}, &no).unwrap().proof, vec![0xab, 0xcd]);
        }
        assert_eq!(starts(), before + 2);
        assert!(Pa2Seat::seats(&cfg, 1, &["nohost".into()], limit, &slot).is_err());
        assert!(Pa2Seat::seats(&ProverConfig::default(), 2, &[], limit, &slot).is_err(), "the OpenVM prover has no seats");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Seats proving side by side share the cores: each server starts with the threads its
    /// configuration gives, and a server of other threads is not reused.
    #[cfg(unix)]
    #[test]
    fn seats_prove_with_the_threads_they_are_given() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("z0-pa2-threads-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("keys")).unwrap();
        std::fs::write(d.join("keys/manifest.txt"), "").unwrap();
        let exe = d.join("ok.sh");
        let j = "\"backend\":\"cpu\",\"zeroize_on_free\":false,\"params_id\":\"p1\"";
        std::fs::write(&exe, format!("#!/bin/sh\nif [ \"$1\" = info ]; then echo '{{{j}}}'; exit 0; fi\necho \"t${{RAYON_NUM_THREADS:-all}}\" >> \"$0.starts\"\necho '{{\"ready\":true,{j}}}'\nwhile read -r cmd hex; do echo \"{{\\\"proof\\\":\\\"$hex\\\"}}\"; done\n")).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        let starts = || std::fs::read_to_string(exe.with_extension("sh.starts")).unwrap_or_default().lines().map(String::from).collect::<Vec<_>>();
        let mut cfg = ProverConfig {
            work_dir: Some(d.join("work")),
            nice: None,
            ..ProverConfig::pa2(Pa2Config { exe: exe.clone(), suite: 2, kind: "pa2-v1".into(), keys: d.join("keys"), manifest_sha3_512: "ab".repeat(64), cache: d.join("cache") })
        };
        cfg.threads = Some(5);
        let no = AtomicBool::new(false);
        let input = b"{\"input\":[\"0x01abcd\"]}";
        let seats = Pa2Seat::seats(&cfg, 2, &[], Duration::from_secs(1), &crate::prover_slot::ProverSlot::none()).unwrap();
        std::thread::scope(|s| {
            for seat in &seats {
                s.spawn(|| assert_eq!(seat.prove(input, &mut |_| {}, &no).unwrap().proof, vec![0xab, 0xcd]));
            }
        });
        assert_eq!(starts(), ["t5", "t5"]);
        let mut held = None;
        let p = cfg.pa2.clone().unwrap();
        cfg.threads = None;
        prove_local(&mut held, &cfg, &p, transport_bytes(input).unwrap(), &mut |_| {}, &no, Instant::now()).unwrap();
        cfg.threads = Some(10);
        prove_local(&mut held, &cfg, &p, transport_bytes(input).unwrap(), &mut |_| {}, &no, Instant::now()).unwrap();
        prove_local(&mut held, &cfg, &p, transport_bytes(input).unwrap(), &mut |_| {}, &no, Instant::now()).unwrap();
        assert_eq!(starts(), ["t5", "t5", "tall", "t10"]);
        assert!(!serde_json::to_string(&cfg).unwrap().contains("\"threads\""), "never saved");
        let _ = std::fs::remove_dir_all(&d);
    }
}
