//! z0-wallet-rpc: the exchange wallet API. JSON-RPC over HTTP on localhost with a
//! bearer token; methods in `z0_wallet::wallet_rpc`. See docs/exchanges.md.
//!
//! The wallet passphrase is read once at start (`--passphrase-env` / `--passphrase-file`); a
//! full wallet's spending keys are then held in memory for `transfer` (a hot wallet). Run a
//! watch-only wallet file for a deposit-only server. The RPC token is read from `--token-file`
//! or generated into it (mode 0600) when the file does not exist.
//!
//! Proving (`transfer`, `consolidate`): `--prover-kind pa2` with `--pa2-prover` and `--pa2-keys`
//! runs the payment-air prover (`pa2-prover serve`, kept running between proofs). The suite, its
//! kind and its key manifest are read from the node unless given, so a new suite kind (for
//! example the zero-knowledge build, `pa2-d2-pqzk`) needs another `pa2-prover` and key directory
//! and no other change. `--prover-kind openvm` with `--prover`, `--openvm-toml` and `--vmexe` runs
//! the OpenVM prover (suite 1). `auto` (the default) takes whichever is configured.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use zeroize::Zeroizing;

use z0_wallet::store::write_private;
use z0_wallet::prover_slot::ProverSlot;
use z0_wallet::wallet_rpc::{provers_from_config, serve, NodeFactory, Seat, SuiteCheck, WalletService};
use z0_wallet::{HttpNode, NodeRpc, Pa2Options, ProverConfig, Wallet, WalletError};

#[derive(Parser)]
#[command(name = "z0-wallet-rpc", version, about = "z0 exchange wallet JSON-RPC server")]
struct Cli {
    /// Wallet file (full or watch-only).
    #[arg(long, env = "Z0_WALLET_FILE", default_value = "z0-wallet.json")]
    wallet: PathBuf,
    /// Environment variable holding the wallet passphrase.
    #[arg(long, default_value = "Z0_WALLET_PASSPHRASE")]
    passphrase_env: String,
    /// File holding the wallet passphrase (first line).
    #[arg(long)]
    passphrase_file: Option<PathBuf>,
    /// Listen address (keep it on localhost).
    #[arg(long, default_value = "127.0.0.1:9940")]
    listen: String,
    /// Bearer token file for this server (created with a random token if missing).
    #[arg(long, default_value = "z0-wallet-rpc-token")]
    token_file: PathBuf,
    /// z0d RPC URL.
    #[arg(long, default_value = "http://127.0.0.1:9930")]
    node: String,
    /// z0d RPC token file.
    #[arg(long, default_value = "z0-data/rpc-token")]
    node_token_file: PathBuf,
    /// Which prover `transfer` uses: `pa2` (payment-air, `--pa2-prover` and `--pa2-keys`),
    /// `openvm` (`--prover`, `--openvm-toml`, `--vmexe`) or `auto` (pa2 when configured, else
    /// OpenVM when configured, else transfers are disabled).
    #[arg(long, env = "Z0_PROVER_KIND", default_value = "auto")]
    prover_kind: String,
    /// `z0-openvm-prover` executable.
    #[arg(long, env = "Z0_PROVER")]
    prover: Option<PathBuf>,
    #[arg(long, env = "Z0_OPENVM_TOML")]
    openvm_toml: Option<PathBuf>,
    #[arg(long, env = "Z0_VMEXE")]
    vmexe: Option<PathBuf>,
    /// `pa2-prover` executable (the payment-air prover; the build decides the proof system, so
    /// the zero-knowledge build is another executable here).
    #[arg(long, env = "Z0_PA2_PROVER")]
    pa2_prover: Option<PathBuf>,
    /// The suite's key directory (manifest.txt + verifying keys, as pinned by the node).
    #[arg(long, env = "Z0_PA2_KEYS")]
    pa2_keys: Option<PathBuf>,
    /// Payment suite id. Default: the newest payment-air suite the node accepts in the next block.
    #[arg(long, env = "Z0_PA2_SUITE")]
    pa2_suite: Option<u16>,
    /// Suite kind (`pa2-v1`, `pa2-d2`, `pa2-d2-pqzk`, ...). Default: the node's kind for the suite.
    #[arg(long, env = "Z0_PA2_KIND")]
    pa2_kind: Option<String>,
    /// SHA3-512 of the key manifest. Default: the node's pin (pa2-prover checks the key
    /// directory against it). Give it to pin the keys independently of the node.
    #[arg(long, env = "Z0_PA2_MANIFEST")]
    pa2_manifest: Option<String>,
    /// Proving-key cache directory (default: <keys>/../pa2-cache).
    #[arg(long, env = "Z0_PA2_CACHE")]
    pa2_cache: Option<PathBuf>,
    /// Where the payment-air prover runs: `auto` (the graphics card when the shape fits its
    /// memory, else the processor), `gpu` or `cpu`.
    #[arg(long, env = "Z0_PROVER_DEVICE")]
    prover_device: Option<String>,
    /// Memory the payment-air prover may use, in GiB (default: what the system has available).
    /// A transfer or merge whose shape needs more is made in steps with smaller shapes.
    #[arg(long, env = "Z0_PROVER_MEMORY_GIB")]
    prover_memory_gib: Option<f64>,
    /// Run the prover at normal priority instead of `nice -n 10`.
    #[arg(long)]
    no_nice: bool,
    /// Merge small notes in the background whenever the wallet holds more than this many
    /// spendable notes (a mining pool's wallet of reward notes). Off by default.
    #[arg(long, env = "Z0_AUTO_CONSOLIDATE")]
    auto_consolidate: Option<usize>,
    /// Note version 3 networks: register the wallet's short address with its first incoming
    /// funds (the registry burn and the fee floor, about 0.015 Z0). Off by default.
    #[arg(long, env = "Z0_AUTO_REGISTER")]
    auto_register: bool,
    /// Notes per automatic merge (a pinned shape: 8 on the mainnet key package, 4 on dev ones).
    #[arg(long, default_value_t = 8)]
    auto_merge_inputs: usize,
    /// This machine's prover slot (exclusive `flock` lock file shared by every prover here):
    /// taken before each witness is built and held while proving.
    #[arg(long, env = "Z0_PROVER_SLOT")]
    prover_slot: Option<PathBuf>,
    /// After a restart, run again the unfinished jobs whose state last changed less than this
    /// many seconds ago; older ones fail with nothing sent. 0: run none again.
    #[arg(long, env = "Z0_RESUME_JOBS_WITHIN", default_value_t = 7200)]
    resume_jobs_within: u64,
    /// Proofs at the same time, each on notes no other proof uses. Every prover on this machine
    /// is its own `pa2-prover serve` with the memory of one proof (payment-air prover only).
    #[arg(long, env = "Z0_PROVERS", default_value_t = 1)]
    provers: usize,
    /// A `pa2-prover serve` behind a TCP address (`host:port`, the lines of the local one in
    /// the clear: loopback, a private link or a tunnel only). Give it once per remote prover;
    /// the first provers are the remote ones. A remote prover that fails or is too slow is
    /// replaced by the local `--pa2-prover` for that proof.
    #[arg(long, env = "Z0_PROVER_REMOTE", value_delimiter = ',')]
    prover_remote: Vec<String>,
    /// Seconds a remote prover may take for one proof.
    #[arg(long, env = "Z0_PROVER_REMOTE_TIMEOUT", default_value_t = 1800)]
    prover_remote_timeout: u64,
    /// Spend a merged note of a job only once it has been in the chain this many seconds
    /// (counted in blocks of the network's block time), on top of the wait until it is final.
    #[arg(long, env = "Z0_OWN_SPEND_WAIT", default_value_t = 0)]
    own_spend_wait: u64,
    /// Confirmations after which `get_transfers` marks a transfer `safe` to credit while the
    /// chain runs without finality or finality stalled (default 40, twenty minutes). While
    /// finality runs `safe` means final. 0: final only.
    #[arg(long, env = "Z0_CREDIT_DEPTH", default_value_t = z0_wallet::transfers::CREDIT_DEPTH)]
    credit_depth: u64,
    /// Seconds between background syncs with z0d. Reads answer from memory in between; 0
    /// syncs before every read instead.
    #[arg(long, env = "Z0_SYNC_EVERY", default_value_t = 10)]
    sync_every: u64,
    /// Keep at least this many spendable notes for withdrawals: when no job runs, the largest
    /// notes are split in two (payments to this wallet, each costing the fee floor). Off by
    /// default.
    #[arg(long, env = "Z0_KEEP_NOTES")]
    keep_notes: Option<usize>,
    /// Smallest note, in atoms, that counts towards `--keep-notes`; a split never makes a
    /// smaller one.
    #[arg(long, env = "Z0_KEEP_NOTES_MIN", default_value_t = 100_000_000)]
    keep_notes_min: u64,
    /// Days request ids and finished jobs stay in the wallet file: a repeated request id is
    /// answered for that long.
    #[arg(long, env = "Z0_KEEP_JOBS_DAYS", default_value_t = 30)]
    keep_jobs_days: u64,
    /// Seconds a withdrawal waits, queued, for notes on their way (its change, deposits below
    /// the spend depth) before it fails. 0: fail at once.
    #[arg(long, env = "Z0_NOTE_WAIT", default_value_t = 1800)]
    note_wait: u64,
}

/// The prover the options describe: what proves, the payment suite of its proofs, the check
/// against the node before each proof, a line for the start-up message, the most inputs of one
/// proof and the shapes its keys pin. `None`: no prover.
type Prover = (Vec<Seat>, u16, Option<SuiteCheck>, String, usize, Vec<(usize, usize)>);

fn prover(cli: &Cli, node: &NodeFactory, slot: &ProverSlot) -> Result<Option<Prover>, WalletError> {
    let bad = |m: String| WalletError::Format(m);
    let openvm = cli.prover.is_some() && cli.openvm_toml.is_some() && cli.vmexe.is_some();
    let kind = match cli.prover_kind.as_str() {
        "auto" if cli.pa2_prover.is_some() => "pa2",
        "auto" if openvm => "openvm",
        "auto" => return Ok(None),
        k @ ("pa2" | "openvm") => k,
        other => return Err(bad(format!("--prover-kind must be auto, pa2 or openvm, not `{other}`"))),
    };
    let mut cfg = if kind == "pa2" {
        let exe = cli.pa2_prover.clone().ok_or_else(|| bad("--prover-kind pa2 needs --pa2-prover (or Z0_PA2_PROVER)".into()))?;
        let keys = cli.pa2_keys.clone().ok_or_else(|| bad("--prover-kind pa2 needs --pa2-keys (or Z0_PA2_KEYS)".into()))?;
        let options = Pa2Options { exe, keys, cache: cli.pa2_cache.clone(), suite: cli.pa2_suite, kind: cli.pa2_kind.clone(), manifest_sha3_512: cli.pa2_manifest.clone() };
        let pa2 = options.resolve(node().as_mut()).map_err(|e| if options.needs_node() { bad(format!("reading the payment suite from z0d: {e} (or pass --pa2-suite, --pa2-kind and --pa2-manifest)")) } else { e })?;
        ProverConfig::pa2(pa2)
    } else {
        match (&cli.prover, &cli.openvm_toml, &cli.vmexe) {
            (Some(p), Some(t), Some(v)) => ProverConfig::new(p.clone(), t.clone(), v.clone()),
            _ => return Err(bad("--prover-kind openvm needs --prover, --openvm-toml and --vmexe".into())),
        }
    };
    cfg.device = cli.prover_device.clone();
    cfg.memory_limit = cli.prover_memory_gib.map(|g| (g * (1u64 << 30) as f64) as u64);
    if cli.no_nice {
        cfg.nice = None;
    }
    cfg.check()?;
    let cap = cfg.max_inputs();
    let shapes = cfg.shapes();
    let what = match &cfg.pa2 {
        Some(p) => format!("payment-air prover, suite {} ({})", p.suite, p.kind),
        None => "OpenVM prover, suite 1".to_string(),
    };
    if cli.provers == 0 {
        return Err(bad("--provers must be at least 1".into()));
    }
    let (seats, suite, check) = provers_from_config(cfg, cli.provers, &cli.prover_remote, std::time::Duration::from_secs(cli.prover_remote_timeout), slot)?;
    let what = match (seats.len(), seats.iter().filter(|s| !s.local).count()) {
        (1, 0) => what,
        (n, 0) => format!("{what}, {n} provers"),
        (n, remote) => format!("{what}, {n} provers ({remote} remote)"),
    };
    // Fail at start, not at the first withdrawal, when the node is up and disagrees. A node that
    // does not answer yet is not an error here: the check runs again before every proof.
    if let Some(check) = &check {
        match check(node().as_mut()) {
            Ok(()) => {}
            Err(WalletError::Node(e)) => eprintln!("z0-wallet-rpc: warning: could not compare the payment suite with z0d yet ({e}); it is checked before every proof"),
            Err(e) => return Err(e),
        }
    }
    Ok(Some((seats, suite, check, what, cap, shapes)))
}

fn run(cli: &Cli) -> Result<(), WalletError> {
    if !cli.listen.starts_with("127.0.0.1:") && !cli.listen.starts_with("localhost:") && !cli.listen.starts_with("[::1]:") {
        eprintln!("z0-wallet-rpc: warning: listening on {} (not localhost); put TLS and a firewall in front of it", cli.listen);
    }
    let pass = match &cli.passphrase_file {
        Some(p) => Zeroizing::new(std::fs::read_to_string(p)?),
        None => Zeroizing::new(std::env::var(&cli.passphrase_env).map_err(|_| WalletError::Keys(format!("no passphrase: set {} or pass --passphrase-file", cli.passphrase_env)))?),
    };
    let pass = Zeroizing::new(pass.lines().next().unwrap_or("").to_string());
    let wallet = Wallet::open(&cli.wallet, pass.as_bytes())?;
    let keys = if wallet.is_watch_only() { None } else { Some(wallet.unlock(pass.as_bytes())?) };
    drop(pass);

    let token = match std::fs::read_to_string(&cli.token_file) {
        Ok(t) => Zeroizing::new(t.trim().to_string()),
        Err(_) => {
            let mut b = [0u8; 32];
            getrandom::fill(&mut b).map_err(|_| WalletError::Keys("operating system entropy unavailable".into()))?;
            let t = Zeroizing::new(hex::encode(b));
            write_private(&cli.token_file, t.as_bytes())?;
            eprintln!("z0-wallet-rpc: wrote a new RPC token to {}", cli.token_file.display());
            t
        }
    };
    if token.len() < 16 {
        return Err(WalletError::Keys("RPC token too short (16 characters minimum)".into()));
    }
    let node_token = Zeroizing::new(std::fs::read_to_string(&cli.node_token_file)?);
    let (url, nt) = (cli.node.clone(), node_token.trim().to_string());
    let node: NodeFactory = Arc::new(move || Box::new(HttpNode::new(&url, &nt)) as Box<dyn NodeRpc>);

    let watch = keys.is_none();
    // A watch-only wallet never proves: its prover options are not even read.
    let slot = ProverSlot { path: cli.prover_slot.clone() };
    let prover = if watch { None } else { prover(cli, &node, &slot)? };
    let how = match &prover {
        _ if watch => String::new(),
        Some((_, _, _, what, _, _)) => format!(", {what}"),
        None => ", transfers disabled: no prover configured".to_string(),
    };
    let (seats, suite, check, cap, shapes) = match prover {
        Some((p, s, c, _, cap, shapes)) => (p, s, c, cap, shapes),
        None => (vec![], 1, None, z0_wallet::MAX_MULTI_INPUTS, z0_wallet::ProverConfig::default().shapes()),
    };
    let service = Arc::new(
        WalletService::new(wallet, cli.wallet.clone(), keys, node, seats.first().map(|s| s.prove.clone()))
            .with_provers(seats)
            .with_suite(suite, check)
            .with_slot(slot)
            .with_own_spend_wait(cli.own_spend_wait)
            .with_credit_depth(cli.credit_depth)
            .with_job_keep(cli.keep_jobs_days.saturating_mul(86_400))
            .with_note_wait(std::time::Duration::from_secs(cli.note_wait))
            .with_input_cap(cap)
            .with_shapes(shapes),
    );
    // Before the first request: locks of stopped proofs are lifted and unfinished jobs go on.
    let resumed = service.resume_jobs(cli.resume_jobs_within)?;
    if !resumed.is_empty() {
        eprintln!("z0-wallet-rpc: took up {} unfinished job(s) from before the restart", resumed.len());
    }
    if cli.sync_every > 0 {
        service.background_sync(std::time::Duration::from_secs(cli.sync_every));
    }
    if let Some(many) = cli.auto_consolidate {
        service.auto_consolidate(many, cli.auto_merge_inputs, std::time::Duration::from_secs(300));
    }
    if let Some(keep) = cli.keep_notes.filter(|k| *k > 0) {
        service.keep_notes(keep, cli.keep_notes_min, std::time::Duration::from_secs(60));
    }
    if cli.auto_register {
        service.auto_register(std::time::Duration::from_secs(60));
    }
    eprintln!("z0-wallet-rpc: serving {} on http://{} ({}{how})", cli.wallet.display(), cli.listen, if watch { "watch-only" } else { "hot wallet" });
    serve(service, &cli.listen, &token)?;
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("z0-wallet-rpc: {e}");
            ExitCode::FAILURE
        }
    }
}
