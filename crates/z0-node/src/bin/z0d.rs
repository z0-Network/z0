//! z0d: the z0 node.
//! Usage: z0d [--network main|test|dev] [--proxy host:port] [--public-rpc addr:port
//!            [--public-rpc-trust-proxy] [--public-rpc-max-request-mib N] [--public-rpc-rate R]]
//!            [--max-inbound N] [--min-relay-fee ATOMS_PER_MIB]
//!            [--seed host:port ...] [--no-discovery] [--outbound N] [--outbound-settled N]
//!            [--advertise auto|off|host:port] [--upnp] [--archive | --prune-depth N]
//!            [--voter host:port [--voter-listen addr:port] [--voter-setup FILE]]
//!            [--epoch-roots [--epoch-threads N] [--epoch-force]]
//!            [data_dir] [rpc_addr] [p2p_listen_addr] [peer ...]
//!        z0d status [--network main|test|dev] [--json] [data_dir] [rpc_addr]
//!        z0d genesis --network main|test --premine X --founder1 X --founder2 X --development X
//!            --pa2-keys DIR --sa2-keys DIR --anchoring FILE [--genesis-time UNIX]
//!            --governance-key KEY [--governance-threshold N]
//!            --aux-treasury HEX_SCRIPT|ltc:ADDR|doge:ADDR|dgb:ADDR|xec:ADDR
//!            [--initial-hashrate sha256d=H/s] [--initial-hashrate scrypt=H/s]
//!            [--initial-hashrate qpow=H/s] [--data-dir DIR] [--print]
//!        z0d genesis --network dev --premine X [--name z0-dev...] [--dev-option a,b] [...]
//!        z0d version | capabilities
//!        z0d verify-proof payment|stake --bundle DIR --input FILE --proof FILE [--duty HEX]
//!        z0d snapshot export [--digest-form] BLOCK_STORE OUT HEIGHT | snapshot verify FILE
//! `z0d status` asks the running node why its tip is not moving and prints one screen (exit
//! code 2 when no lane produces blocks). docs/deployment.md "When the tip does not move".
//! `X` is a z0 address or a hex capability made for that network. Networks with mainnet rules
//! have note version 3, so `X` is a version 3 capability (`z0-wallet create --note-version 3`),
//! and the key directories are the note version 3 packages.
//!
//! `version` prints the build; `capabilities` prints one JSON object with the build's features
//! and the suite pins of main. `verify-proof` checks one proof offline under those pins: `DIR`
//! holds `payment-suites/pa2-main` and `stake-suites/sa2-main`, `--input` is the prover input the
//! proof was made from. Exit status 0 only for a valid proof. Release packaging runs it
//! (`z0_node::selfcheck`).
//!
//! `--voter host:port` also runs z0-voter (installed next to z0d) in `<data_dir>/voter`: it votes
//! with the weekly keys a paired wallet registers, and the wallet reaches it at `host:port`. The
//! pairing code is printed at start. The voter listens at that port on all interfaces, or on
//! 127.0.0.1 when `host` is a loopback address, unless `--voter-listen` names another address;
//! it answers only requests signed with a pairing secret. It stops with z0d. `--voter-setup` first takes a
//! voter key the wallet made; once taken, the option is ignored on later starts.
//!
//! Proofs (`z0_node::prune`): z0d drops the proofs of stored blocks one day (2,880 blocks)
//! below the tip; ids, statements and rewards stay. `--prune-depth N` (z0d.json `prune_depth`,
//! N at least 2,880) keeps N blocks of proofs instead, 20160 for seven days. A node follows a
//! reorganization only as deep as the proofs it keeps. `--archive` (z0d.json `archive`) keeps every block
//! whole, as seeds do: only archive nodes serve the blocks a new node needs whole. It does not
//! bring back proofs dropped before: an archive node starts on a new data directory.
//!
//! Epoch roots (`z0_node::epochs`): a node verifies the root a peer offers for an epoch and then
//! takes that epoch's blocks without their payment proofs. `--epoch-roots` also makes roots for
//! the epochs that become final while it runs, on `--epoch-threads` low-priority threads
//! (default 2), and serves them; it needs the proofs, so it suits an archive node that syncs
//! with it on. On main a root takes hours of CPU and about 24 GiB of memory; below that z0d makes
//! none unless `--epoch-force`. It reads the key package's dummy proofs from its directory.
//!
//! `snapshot export` writes the main chain's blocks 1 to HEIGHT from a block store (a node's
//! `blocks.z0`, read only) as a snapshot a new wallet node starts from; `snapshot verify` checks
//! one (`z0_node::snapshot`). With `--digest-form` the blocks go without their proofs, for
//! nodes from 2.0.0 on.
//!
//! Networks (`z0_node::profile`):
//! * `main` (the default, `z0-main`) and `test` (`z0-test`) run from `<data_dir>/genesis.json`.
//!   `z0d genesis` writes it once and prints the genesis id; every node of the network holds
//!   the identical file, and z0d checks it against the profile at every start. z0d never
//!   creates or changes it. Initialisation: docs/deployment.md.
//! * `dev` runs from `<data_dir>/network.json`, created with dev defaults on first start (or
//!   written by the devnet kit, or by `z0d genesis --network dev` for mainnet rules).
//!
//! Defaults: data dir `z0-data`, RPC `127.0.0.1:9930`, P2P `127.0.0.1:9931` (test +10000, dev
//! +20000).
//! A peer is `host:port`, optionally pinned to an identity: `host:port#<64-hex fingerprint>`.
//! `--proxy` sends every outbound peer connection through a SOCKS5 proxy (e.g. Tor's
//! 127.0.0.1:9050; `.onion` peers then work). `<data_dir>/z0d.json` may add peers, pins, the
//! proxy and Dandelion parameters (`z0_node::config`).
//! Discovery (`z0_node::p2p`): z0d learns peer addresses from its peers, keeps them in
//! `<data_dir>/peers.txt` and holds `--outbound` (default 8) outbound peers from them, one per
//! network group. `peer` arguments stay connected always; of the `--seed` peers one
//! is held at a time. `--outbound-settled` lets a node in step with the chain keep fewer.
//! `--no-discovery` keeps only the configured
//! peers (and seeds). `--advertise` (default `auto` when the P2P address is not loopback, else
//! `off`): the node advertises its address once a peer has dialed it back; with `--proxy` it
//! never does. `--upnp` asks the router to open the P2P port (UPnP IGD, NAT-PMP).
//! `--parent-stdin` ends z0d when its standard input closes: a program that starts z0d holds
//! the other end, so the node never outlives it. If its standard error is a file, z0d then
//! keeps that file below 16 MiB (`z0_node::logfile`).
//! The RPC method `stop` ends z0d cleanly (the desktop wallet stops its built-in node this way),
//! and so do SIGINT and SIGTERM (`z0_node::signals`).
//! The RPC token is created in `<data_dir>/rpc-token` on first start (like bitcoind's cookie);
//! the P2P identity (ML-DSA-87) in `<data_dir>/p2p-identity` (mode 0600). Its fingerprint is
//! printed at start: give it to operators who want to pin this node.
//! Public light-wallet RPC (off by default, `z0_node::public_rpc`): `--public-rpc addr:port`
//! serves the light-wallet methods without a token, rate-limited per client. Put it behind a
//! TLS proxy and add `--public-rpc-trust-proxy` (client address from `X-Forwarded-For` on
//! loopback). `--public-rpc-max-request-mib N` (default: one payment of the chain's largest
//! proof), `--public-rpc-rate R` (tokens per second per client, default 20). docs/deployment.md.
//! Limits (docs/deployment.md "Denial-of-service limits"): `--max-inbound N` inbound peers at
//! once (default 64; 4 per address, 8 per subnet); `--min-relay-fee N` the smallest payment
//! fee admitted, in atoms per MiB of statement and proof (default 0, the wallet's default
//! `zero` fee tier).
//! Proofs: main and test verify payments with the PA2 suite and stake transactions with the
//! SA2 suite (build with `--features payment-air,stake-air`; the key directories are named in
//! genesis.json and pinned by their manifest digests). Native staking (`dev-stake-native`) is
//! dev tooling and is refused on main and test.
//! Privacy: docs/privacy.md.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use z0_node::config::NodeConfig;
use z0_node::profile::{GenesisOptions, Profile, GENESIS_FILE, NETWORK_FILE};
use z0_node::p2p::{Advertise, Discovery, Network, PeerTarget};
use z0_node::transport::Identity;
use z0_node::node::lock_node;
use z0_node::{public_rpc, rpc, Node};

fn fail(msg: String) -> ! {
    eprintln!("z0d: {msg}");
    std::process::exit(1);
}

/// `z0d snapshot export [--digest-form] BLOCK_STORE OUT HEIGHT` and `z0d snapshot verify FILE`.
fn snapshot(raw: Vec<String>) -> ! {
    let args: Vec<&str> = raw.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["export", from, out, height] | ["export", "--digest-form", from, out, height] => {
            let digest_form = args.len() == 5;
            let height = height.parse().unwrap_or_else(|_| fail(format!("snapshot: bad height {height}")));
            z0_node::snapshot::export(from.as_ref(), out.as_ref(), height, digest_form).unwrap_or_else(|e| fail(format!("snapshot: {e}")));
            println!("{out}: blocks 1 to {height}");
        }
        ["verify", file] => {
            let height = z0_node::snapshot::verify(file.as_ref()).unwrap_or_else(|e| fail(format!("snapshot: {e}")));
            println!("{file}: main chain blocks 1 to {height}");
        }
        _ => fail("usage: z0d snapshot export [--digest-form] BLOCK_STORE OUT HEIGHT | snapshot verify FILE".into()),
    }
    std::process::exit(0);
}

/// `z0d genesis --network main|test|dev ...`: write the parameters of a new chain
/// (`genesis.json` for main and test, `network.json` for a dev network with mainnet rules)
/// into an empty data directory and print the genesis id.
fn genesis(raw: Vec<String>) -> ! {
    let mut o = GenesisOptions { genesis_time: rpc::now(), ..GenesisOptions::default() };
    let (mut network, mut dir, mut print_only) = (None, PathBuf::from("z0-data"), false);
    let mut it = raw.into_iter();
    while let Some(k) = it.next() {
        if k == "--print" {
            print_only = true;
            continue;
        }
        let v = it.next().unwrap_or_else(|| fail(format!("genesis: {k} needs a value")));
        match k.as_str() {
            "--network" => network = Some(v),
            "--data-dir" => dir = PathBuf::from(v),
            "--name" => o.name = Some(v),
            "--genesis-time" => o.genesis_time = v.parse().unwrap_or_else(|_| fail("genesis: --genesis-time is unix seconds".into())),
            "--premine" => o.premine = v,
            "--founder1" => o.founders[0] = Some(v),
            "--founder2" => o.founders[1] = Some(v),
            "--development" => o.development = Some(v),
            "--target-bits" => o.target_bits = Some(v.parse().unwrap_or_else(|_| fail("genesis: --target-bits is 1..=255".into()))),
            "--pa2-keys" => o.pa2_keys = Some(v),
            "--sa2-keys" => o.sa2_keys = Some(v),
            "--anchoring" => {
                let text = std::fs::read(&v).unwrap_or_else(|e| fail(format!("genesis: {v}: {e}")));
                o.anchoring = Some(serde_json::from_slice(&text).unwrap_or_else(|e| fail(format!("genesis: {v}: not anchoring pins: {e}"))));
            }
            "--dev-option" => o.dev_options.extend(v.split(',').map(str::to_string)),
            "--governance-key" => o.governance_keys.push(v),
            "--aux-treasury" => o.aux_treasury = Some(v),
            "--initial-hashrate" => {
                // family=hashes per second, e.g. sha256d=2.5e15
                let (f, h) = v.split_once('=').unwrap_or_else(|| fail("genesis: --initial-hashrate is family=H/s".into()));
                let i = match f {
                    "sha256d" => 0,
                    "qpow" => 1,
                    "scrypt" => 2,
                    _ => fail(format!("genesis: --initial-hashrate: unknown family `{f}` (sha256d, qpow, scrypt)")),
                };
                o.initial_hashrate[i] = Some(h.parse().unwrap_or_else(|_| fail(format!("genesis: --initial-hashrate {v}: not a number"))));
            }
            "--governance-threshold" => o.governance_threshold = Some(v.parse().unwrap_or_else(|_| fail("genesis: --governance-threshold is 1..=5".into()))),
            _ => fail(format!("genesis: unknown option {k}")),
        }
    }
    let profile = Profile::parse(&network.unwrap_or_else(|| fail("genesis: --network main|test|dev is required".into()))).unwrap_or_else(|e| fail(e));
    let params = z0_node::profile::genesis_params(profile, &o).unwrap_or_else(|e| fail(format!("genesis: {e}")));
    z0_node::profile::check_packages(&params).unwrap_or_else(|e| fail(format!("genesis: {e}")));
    let id = z0_node::node::genesis_id(&params).unwrap_or_else(|e| fail(format!("genesis: {e:?}")));
    let json = serde_json::to_string_pretty(&params).expect("parameters");
    if print_only {
        println!("{json}");
    } else {
        let path = dir.join(profile.file());
        if dir.join(GENESIS_FILE).exists() || dir.join(NETWORK_FILE).exists() || dir.join("blocks.z0").exists() {
            fail(format!("genesis: {} already holds a chain; use a new data directory", dir.display()));
        }
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| fail(format!("genesis: {}: {e}", dir.display())));
        std::fs::write(&path, &json).unwrap_or_else(|e| fail(format!("genesis: {}: {e}", path.display())));
        eprintln!("z0d genesis: wrote {}", path.display());
    }
    eprintln!("z0d genesis: network {} (profile {}, emission {})", params.network, profile.name(), params.emission().name);
    for s in &o.dev_options {
        eprintln!("z0d genesis: DEV OPTION {s}");
    }
    println!("genesis_id {}", hex::encode(id));
    std::process::exit(0);
}

/// `z0d status [--network main|test|dev] [data_dir] [rpc_addr]`: ask the running node why its
/// tip is not moving and print the answer (docs/deployment.md). Changes nothing.
fn status(raw: Vec<String>) -> ! {
    let mut network = Profile::Main;
    let mut json = false;
    let mut args: Vec<String> = Vec::new();
    let mut it = raw.into_iter();
    while let Some(a) = it.next() {
        if a == "--network" || a.starts_with("--network=") {
            let v = a.strip_prefix("--network=").map(str::to_string).unwrap_or_else(|| it.next().unwrap_or_else(|| fail("--network needs main|test|dev".into())));
            network = Profile::parse(&v).unwrap_or_else(|e| fail(e));
        } else if a == "--json" {
            json = true;
        } else {
            args.push(a);
        }
    }
    let dir = PathBuf::from(args.first().map(String::as_str).unwrap_or("z0-data"));
    let rpc_addr = args.get(1).cloned().unwrap_or_else(|| format!("127.0.0.1:{}", network.default_ports().0));
    let token_path = dir.join("rpc-token");
    let token = std::fs::read_to_string(&token_path).unwrap_or_else(|e| fail(format!("status: {}: {e}", token_path.display())));
    let report = z0_node::stall::ask(&rpc_addr, token.trim(), "getstallreport").unwrap_or_else(|e| fail(format!("status: {e} (is z0d running?)")));
    if json {
        let mut report = report.clone();
        report["build"] = serde_json::json!(z0_node::rpc::version());
        println!("{}", serde_json::to_string_pretty(&report).expect("report"));
    } else {
        if z0_ledger::z0_core::ONE_DAY {
            println!("build: one-day (main with a reward maturity of 2,880 blocks)");
        }
        print!("{}", z0_node::stall::render(&report));
    }
    std::process::exit(if report["stalled"] == serde_json::json!(true) { 2 } else { 0 });
}

/// `z0d verify-proof payment|stake --bundle DIR --input FILE --proof FILE [--duty HEX]`.
fn verify_proof(raw: Vec<String>) -> ! {
    let mut it = raw.into_iter();
    let kind = it.next().unwrap_or_default();
    let (mut bundle, mut input, mut proof, mut duty) = (None, None, None, None);
    while let Some(k) = it.next() {
        let v = it.next().unwrap_or_else(|| fail(format!("verify-proof: {k} needs a value")));
        match k.as_str() {
            "--bundle" => bundle = Some(PathBuf::from(v)),
            "--input" => input = Some(v),
            "--proof" => proof = Some(v),
            "--duty" => {
                let d: Option<[u8; 32]> = hex::decode(v.trim()).ok().and_then(|b| b.try_into().ok());
                duty = Some(d.unwrap_or_else(|| fail("verify-proof: --duty is 64 hex characters".into())));
            }
            _ => fail(format!("verify-proof: unknown argument {k}")),
        }
    }
    let (Some(bundle), Some(input), Some(proof)) = (bundle, input, proof) else {
        fail("verify-proof: needs --bundle, --input and --proof".into());
    };
    let read = |p: &str| std::fs::read(p).unwrap_or_else(|e| fail(format!("verify-proof: {p}: {e}")));
    let (input, proof) = (read(&input), read(&proof));
    let result = match kind.as_str() {
        "payment" => z0_node::selfcheck::verify_payment(&bundle, &input, &proof),
        "stake" => z0_node::selfcheck::verify_stake(&bundle, &input, &proof, duty),
        _ => fail("verify-proof: the first argument is payment or stake".into()),
    };
    match result {
        Ok(what) => {
            println!("verified: {kind} proof ({what}, {} bytes)", proof.len());
            std::process::exit(0);
        }
        Err(e) => fail(format!("verify-proof: {kind} proof refused: {e}")),
    }
}

/// Blocks and proofs are allocated and freed tens of MiB at a time. glibc would raise its mmap
/// threshold to their size and keep what they freed in the heap: hundreds of MiB after a sync.
/// A fixed 1 MiB threshold gives it back. `MALLOC_MMAP_THRESHOLD_` in the environment wins.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn return_freed_memory() {
    if std::env::var_os("MALLOC_MMAP_THRESHOLD_").is_none() {
        // SAFETY: only sets an allocator parameter, before any other thread exists.
        unsafe { libc::mallopt(libc::M_MMAP_THRESHOLD, 1 << 20) };
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn return_freed_memory() {}

/// The root prover of this network for `--epoch-roots`, or `None` (with the reason printed).
/// A real root needs about 24 GiB of memory: below that none is made unless `force`.
fn epoch_prover(node: &z0_node::node::Node, dir: &Path, threads: usize, force: bool) -> Option<Box<dyn z0_ledger::epoch::EpochRootProver>> {
    if !node.epochs().enabled() {
        eprintln!("z0d: --epoch-roots: this network has no epoch roots in this build or no key package; none are made");
        return None;
    }
    if node.params().is_dev() {
        eprintln!("z0d: making epoch roots (dev kind)");
        return Some(Box::new(z0_node::epochs::DevRoot));
    }
    real_epoch_prover(node, dir, threads, force)
}

#[cfg(feature = "pqzk")]
fn real_epoch_prover(node: &z0_node::node::Node, dir: &Path, threads: usize, force: bool) -> Option<Box<dyn z0_ledger::epoch::EpochRootProver>> {
    use z0_node::epoch_mixed::{producer, total_memory, PRODUCER_MEMORY};
    let total = total_memory().unwrap_or(0);
    if total < PRODUCER_MEMORY && !force {
        eprintln!(
            "z0d: --epoch-roots: a root needs about {} GiB of memory and this machine has {} GiB; none are made (--epoch-force makes them anyway)",
            PRODUCER_MEMORY >> 30,
            total >> 30
        );
        return None;
    }
    match producer(node.params(), dir, threads) {
        Ok(p) => {
            eprintln!("z0d: making epoch roots on {threads} threads at the lowest priority");
            Some(Box::new(p))
        }
        Err(e) => {
            eprintln!("z0d: --epoch-roots: {e}; none are made");
            None
        }
    }
}

#[cfg(not(feature = "pqzk"))]
fn real_epoch_prover(_: &z0_node::node::Node, _: &Path, threads: usize, _: bool) -> Option<Box<dyn z0_ledger::epoch::EpochRootProver>> {
    eprintln!("z0d: --epoch-roots: this build cannot make the roots of this network ({threads} threads asked); none are made");
    None
}

/// Run the calling thread at the lowest priority, so proving never slows the node.
#[cfg(target_os = "linux")]
fn lower_priority() {
    // SAFETY: changes the nice value of the calling thread only.
    unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 19) };
}

#[cfg(not(target_os = "linux"))]
fn lower_priority() {}

fn main() {
    return_freed_memory();
    let mut proxy_arg: Option<String> = None;
    let mut network: Option<Profile> = None;
    let mut public = PublicArgs::default();
    let mut max_inbound: Option<usize> = None;
    let mut min_relay_fee: Option<u64> = None;
    let mut net_args = NetArgs::default();
    let mut parent_stdin = false;
    let mut voter = VoterArgs::default();
    let mut args: Vec<String> = Vec::new();
    let mut raw = std::env::args().skip(1);
    let first = raw.next();
    if first.as_deref() == Some("genesis") {
        genesis(raw.collect());
    }
    match first.as_deref() {
        Some("status") => status(raw.collect()),
        Some("version" | "--version") => {
            println!("z0d {}", rpc::version());
            return;
        }
        Some("capabilities" | "--capabilities") => {
            println!("{}", z0_node::selfcheck::capabilities());
            return;
        }
        Some("verify-proof") => verify_proof(raw.collect()),
        Some("snapshot") => snapshot(raw.collect()),
        _ => {}
    }
    let mut raw = first.into_iter().chain(raw);
    while let Some(a) = raw.next() {
        if a == "--proxy" {
            proxy_arg = Some(raw.next().unwrap_or_else(|| fail("--proxy needs host:port".into())));
        } else if let Some(v) = a.strip_prefix("--proxy=") {
            proxy_arg = Some(v.to_string());
        } else if a == "--network" || a.starts_with("--network=") {
            let v = a.strip_prefix("--network=").map(str::to_string).unwrap_or_else(|| raw.next().unwrap_or_else(|| fail("--network needs main|test|dev".into())));
            network = Some(Profile::parse(&v).unwrap_or_else(|e| fail(e)));
        } else if a == "--public-rpc" || a.starts_with("--public-rpc=") {
            let v = a.strip_prefix("--public-rpc=").map(str::to_string).unwrap_or_else(|| raw.next().unwrap_or_else(|| fail("--public-rpc needs addr:port".into())));
            public.addr = Some(v);
        } else if a == "--max-inbound" || a.starts_with("--max-inbound=") {
            let v = a.strip_prefix("--max-inbound=").map(str::to_string).unwrap_or_else(|| raw.next().unwrap_or_default());
            max_inbound = Some(v.parse().ok().filter(|n| (1..=4096).contains(n)).unwrap_or_else(|| fail("--max-inbound needs 1..=4096".into())));
        } else if a == "--min-relay-fee" || a.starts_with("--min-relay-fee=") {
            let v = a.strip_prefix("--min-relay-fee=").map(str::to_string).unwrap_or_else(|| raw.next().unwrap_or_default());
            min_relay_fee = Some(v.parse().unwrap_or_else(|_| fail("--min-relay-fee needs atoms per MiB (an integer)".into())));
        } else if a == "--seed" || a.starts_with("--seed=") {
            let v = a.strip_prefix("--seed=").map(str::to_string).unwrap_or_else(|| raw.next().unwrap_or_default());
            net_args.seeds.push(PeerTarget::parse(&v).unwrap_or_else(|e| fail(format!("--seed: {e}"))));
        } else if a == "--archive" {
            net_args.archive = true;
        } else if a == "--prune-depth" || a.starts_with("--prune-depth=") {
            let v = a.strip_prefix("--prune-depth=").map(str::to_string).unwrap_or_else(|| raw.next().unwrap_or_default());
            net_args.prune_depth = Some(v.parse().unwrap_or_else(|_| fail("--prune-depth needs a number of blocks".into())));
        } else if a == "--epoch-roots" {
            net_args.epoch_roots = true;
        } else if a == "--epoch-force" {
            net_args.epoch_force = true;
        } else if a == "--epoch-threads" || a.starts_with("--epoch-threads=") {
            let v = a.strip_prefix("--epoch-threads=").map(str::to_string).unwrap_or_else(|| raw.next().unwrap_or_default());
            net_args.epoch_threads = Some(v.parse().ok().filter(|n| (1..=64).contains(n)).unwrap_or_else(|| fail("--epoch-threads needs 1..=64".into())));
        } else if a == "--no-discovery" {
            net_args.no_discovery = true;
        } else if a == "--parent-stdin" {
            parent_stdin = true;
        } else if a == "--upnp" {
            net_args.upnp = true;
        } else if a == "--outbound" || a.starts_with("--outbound=") {
            let v = a.strip_prefix("--outbound=").map(str::to_string).unwrap_or_else(|| raw.next().unwrap_or_default());
            net_args.outbound = Some(v.parse().ok().filter(|n| (1..=32).contains(n)).unwrap_or_else(|| fail("--outbound needs 1..=32".into())));
        } else if a == "--outbound-settled" || a.starts_with("--outbound-settled=") {
            let v = a.strip_prefix("--outbound-settled=").map(str::to_string).unwrap_or_else(|| raw.next().unwrap_or_default());
            net_args.outbound_settled = Some(v.parse().ok().filter(|n| (1..=32).contains(n)).unwrap_or_else(|| fail("--outbound-settled needs 1..=32".into())));
        } else if a == "--advertise" || a.starts_with("--advertise=") {
            net_args.advertise = Some(a.strip_prefix("--advertise=").map(str::to_string).unwrap_or_else(|| raw.next().unwrap_or_default()));
        } else if a == "--voter" || a.starts_with("--voter=") {
            voter.address = Some(a.strip_prefix("--voter=").map(str::to_string).unwrap_or_else(|| raw.next().unwrap_or_else(|| fail("--voter needs host:port".into()))));
        } else if a == "--voter-listen" || a.starts_with("--voter-listen=") {
            voter.listen = Some(a.strip_prefix("--voter-listen=").map(str::to_string).unwrap_or_else(|| raw.next().unwrap_or_else(|| fail("--voter-listen needs addr:port".into()))));
        } else if a == "--voter-setup" || a.starts_with("--voter-setup=") {
            voter.setup = Some(PathBuf::from(a.strip_prefix("--voter-setup=").map(str::to_string).unwrap_or_else(|| raw.next().unwrap_or_else(|| fail("--voter-setup needs a file".into())))));
        } else if a == "--public-rpc-trust-proxy" {
            public.trust_proxy = true;
        } else if a == "--public-rpc-max-request-mib" || a.starts_with("--public-rpc-max-request-mib=") {
            let v = a.strip_prefix("--public-rpc-max-request-mib=").map(str::to_string).unwrap_or_else(|| raw.next().unwrap_or_default());
            public.max_request_mib = Some(v.parse().ok().filter(|m| (1..=1536).contains(m)).unwrap_or_else(|| fail("--public-rpc-max-request-mib needs 1..=1536".into())));
        } else if a == "--public-rpc-rate" || a.starts_with("--public-rpc-rate=") {
            let v = a.strip_prefix("--public-rpc-rate=").map(str::to_string).unwrap_or_else(|| raw.next().unwrap_or_default());
            public.rate = Some(v.parse().ok().filter(|r: &f64| *r > 0.0 && *r <= 10_000.0).unwrap_or_else(|| fail("--public-rpc-rate needs tokens per second per client (0 < r <= 10000)".into())));
        } else {
            args.push(a);
        }
    }
    let dir = PathBuf::from(args.first().map(String::as_str).unwrap_or("z0-data"));
    // The default network is main.
    let network = network.unwrap_or(Profile::Main);
    let (rpc_port, p2p_port) = network.default_ports();
    let rpc_addr = args.get(1).cloned().unwrap_or_else(|| format!("127.0.0.1:{rpc_port}"));
    let mut p2p_addr = args.get(2).cloned().unwrap_or_else(|| format!("127.0.0.1:{p2p_port}"));
    z0_node::signals::catch().unwrap_or_else(|e| fail(format!("signals: {e}")));
    if parent_stdin {
        z0_node::signals::stop_with_stdin().unwrap_or_else(|e| fail(format!("--parent-stdin: {e}")));
    }
    let open_files = z0_node::fds::raise_limit();
    // Main and test run only from the genesis.json that `z0d genesis` wrote: z0d never
    // invents genesis values. A dev network.json is created with dev defaults on first start.
    let opened = match network {
        Profile::Main | Profile::Test => {
            if dir.join(NETWORK_FILE).exists() && !dir.join(GENESIS_FILE).exists() {
                fail(format!("{} holds a dev network ({NETWORK_FILE}); start it with --network dev", dir.display()));
            }
            if !dir.join(GENESIS_FILE).exists() {
                fail(format!(
                    "{}: no {GENESIS_FILE}. Copy the network's {GENESIS_FILE} into the data directory, or initialise the chain with `z0d genesis --network {} --data-dir {} ...` (docs/deployment.md)",
                    dir.display(),
                    network.name(),
                    dir.display()
                ));
            }
            Node::open_existing(&dir)
        }
        Profile::Dev => Node::open(&dir, rpc::now()),
    };
    let (node, report) = match opened {
        Ok(v) => v,
        Err(e) => fail(format!("cannot open {}: {e:?}", dir.display())),
    };
    let have = Profile::of(node.params()).unwrap_or_else(|e| fail(e));
    if have != network {
        fail(format!("{} holds a {} network ({}), not {}; pass --network {}", dir.display(), have.name(), node.params().network, network.name(), have.name()));
    }
    eprintln!(
        "z0d {}: network {} ({}), emission {}, {} s blocks, genesis {}",
        env!("CARGO_PKG_VERSION"),
        node.params().network,
        have.name(),
        node.params().emission().name,
        node.params().emission().block_target_seconds,
        hex::encode(node.chain().ledger().genesis_id())
    );
    let config = NodeConfig::load(&dir).unwrap_or_else(|e| fail(e));
    let mut peers: Vec<PeerTarget> = args.iter().skip(3).map(|p| PeerTarget::parse(p).unwrap_or_else(|e| fail(e))).collect();
    peers.extend(config.peer_targets().unwrap_or_else(|e| fail(e)));
    let dandelion = config.dandelion_params().unwrap_or_else(|e| fail(e));
    let proxy = proxy_arg.or(config.proxy.clone());
    eprintln!(
        "z0d: height {} (replayed {} blocks{})",
        node.height(),
        report.replayed,
        if report.truncated_tail { ", truncated an interrupted final record" } else { "" }
    );
    let payment_suites: Vec<String> = node.params().payment_suites.iter().map(|s| format!("{} (suite {}, {})", s.name, s.suite, s.params_id)).collect();
    eprintln!(
        "z0d: private payments {}",
        if payment_suites.is_empty() { "refused (no verifier configured)".to_string() } else { format!("verified by {}", payment_suites.join(", ")) }
    );
    let stake_suites: Vec<String> = node.params().stake_suites.iter().map(|s| format!("{} (suite {}, {})", s.name, s.suite, s.params_id)).collect();
    eprintln!(
        "z0d: stake transactions {}",
        match (stake_suites.is_empty(), node.stake_verifier_name()) {
            (false, _) => format!("verified by {}", stake_suites.join(", ")),
            (true, "dev-native") => "ENABLED (DEV-NATIVE: stakers' witnesses are revealed, NOT private)".to_string(),
            _ => "refused (no stake verifier configured)".to_string(),
        }
    );
    if !payment_suites.is_empty() || !stake_suites.is_empty() {
        eprintln!("z0d: notice: {}", z0_node::profile::rules::PROOF_NOTICE);
    }
    let token_path = dir.join("rpc-token");
    let token = rpc::load_or_create_token(&token_path).unwrap_or_else(|e| fail(format!("rpc-token: {e}")));
    let identity_path = dir.join("p2p-identity");
    let identity = Identity::load_or_create(&identity_path).unwrap_or_else(|e| fail(format!("{}: {e}", identity_path.display())));
    eprintln!("z0d: P2P identity {} ({})", hex::encode(identity.fingerprint()), identity_path.display());
    let mut node = node;
    if let Some(fee) = min_relay_fee {
        node.set_min_relay_fee(fee);
    }
    if net_args.archive || config.archive == Some(true) {
        node.set_prune_depth(None);
        eprintln!("z0d: archive node: no proofs are dropped");
    } else {
        let depth = net_args.prune_depth.or(config.prune_depth).unwrap_or(z0_node::prune::MIN_DEPTH);
        if depth < z0_node::prune::MIN_DEPTH {
            fail(format!("--prune-depth must be at least {} blocks", z0_node::prune::MIN_DEPTH));
        }
        node.set_prune_depth(Some(depth));
        node.set_prune_past_checkpoint(true);
        eprintln!("z0d: proofs of blocks {depth} below the tip are dropped (--archive keeps them)");
    }
    let epoch_prover = net_args.epoch_roots.then(|| epoch_prover(&node, &dir, net_args.epoch_threads.unwrap_or(2), net_args.epoch_force)).flatten();
    if epoch_prover.is_some() {
        node.record_epochs(true);
    }
    let pool = *node.mempool().limits();
    eprintln!(
        "z0d: mempool up to {} MiB, {} payments, minimum relay fee {} atoms per MiB",
        pool.max_bytes >> 20,
        pool.max_entries,
        pool.min_fee_per_mib
    );
    let node = Arc::new(Mutex::new(node));
    {
        let node = node.clone();
        std::thread::spawn(move || match z0_node::statements::fill(&node) {
            Ok(n) if n > 0 => eprintln!("z0d: statements index: {n} blocks added"),
            Ok(_) => {}
            Err(e) => eprintln!("z0d: statements index: {e}"),
        });
    }
    if lock_node(&node).prune_depth().is_none() {
        let node = node.clone();
        std::thread::spawn(move || match z0_node::prune::highest_dropped(&node) {
            Ok(Some(h)) => {
                lock_node(&node).set_whole_from(h + 1);
                eprintln!("z0d: WARNING: this data directory was pruned before: blocks up to {h} are held without their proofs and are not served whole; sync a new directory with --archive to hold them all");
            }
            Ok(None) => {}
            Err(e) => eprintln!("z0d: looking for dropped proofs: {e}"),
        });
    }
    if lock_node(&node).prune_depth().is_some() {
        let node = node.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(60));
            match z0_node::prune::reclaim(&node) {
                Ok(b) if b > 0 => eprintln!("z0d: gave back {} MiB left by dropped proofs", b >> 20),
                Ok(_) => {}
                Err(e) => eprintln!("z0d: proof pruning: {e}"),
            }
            loop {
                match z0_node::prune::run(&node) {
                    Ok(p) if p.records > 0 => eprintln!("z0d: dropped the proofs of {} stored blocks ({} MiB)", p.records, p.freed >> 20),
                    Ok(_) => {}
                    Err(e) => eprintln!("z0d: proof pruning: {e}"),
                }
                std::thread::sleep(std::time::Duration::from_secs(600));
            }
        });
    }
    if let Some(prover) = epoch_prover {
        let node = node.clone();
        std::thread::Builder::new()
            .name("epoch-roots".into())
            .spawn(move || {
                lower_priority();
                let mut next = 0;
                loop {
                    let (n, made) = z0_node::epochs::produce_final(&node, prover.as_ref(), next);
                    next = n;
                    for m in made {
                        match m {
                            Ok(start) => eprintln!("z0d: epoch root {start} made"),
                            Err(e) => eprintln!("z0d: epoch root not made: {e}"),
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_secs(10));
                }
            })
            .unwrap_or_else(|e| fail(format!("epoch roots: {e}")));
    }
    let net = Network::with_identity(node.clone(), rpc::now, identity);
    net.set_dandelion(dandelion);
    let mut limits = net.limits();
    if let Some(n) = max_inbound {
        limits.max_inbound = n;
    }
    if let Some(open) = open_files {
        let public_conns = if public.addr.is_some() { public_rpc::PublicRpcConfig::for_node(&lock_node(&node)).max_connections } else { 0 };
        let outbound = net_args.outbound.or(config.outbound).unwrap_or(Discovery::default().target_outbound).clamp(1, 32) + peers.len();
        let reserve = z0_node::fds::reserve_for(public_conns, outbound);
        z0_node::fds::set_reserve(public_conns, outbound);
        let fit = z0_node::fds::inbound_fit(open, reserve, limits.max_handshaking + z0_node::p2p::REDIRECT_PARALLEL);
        if fit < limits.max_inbound {
            eprintln!(
                "z0d: WARNING: {} inbound peers do not fit the limit of {open} open files; at most {fit} are taken (raise LimitNOFILE or ulimit -n)",
                limits.max_inbound
            );
            limits.max_inbound = fit;
        }
        eprintln!("z0d: up to {open} open files, {reserve} kept for the RPC, the store and outbound peers");
    }
    net.set_limits(limits);
    eprintln!(
        "z0d: P2P limits: messages up to {} MiB, {} inbound peers ({} per address, {} per subnet), misbehaving peers banned {} h",
        net.max_message() >> 20,
        limits.max_inbound,
        limits.max_inbound_per_ip,
        limits.max_inbound_per_subnet,
        limits.ban_duration.as_secs() / 3600
    );
    eprintln!(
        "z0d: payment relay {}",
        if dandelion.enabled {
            format!(
                "Dandelion++ (epoch {} s, fluff probability {}, embargo {} s + exp(mean {} s))",
                dandelion.epoch.as_secs(),
                dandelion.fluff_probability,
                dandelion.embargo_base.as_secs(),
                dandelion.embargo_mean_extra.as_secs()
            )
        } else {
            "broadcast only (Dandelion disabled in z0d.json)".into()
        }
    );
    if let Some(p) = &proxy {
        eprintln!("z0d: outbound peers through SOCKS5 proxy {p}");
    }
    let proxied = proxy.is_some();
    net.set_proxy(proxy);
    if proxied && !p2p_addr.starts_with("127.") && !p2p_addr.starts_with("[::1]") && !p2p_addr.starts_with("localhost") {
        eprintln!("z0d: outbound peers go through a proxy: this node accepts no inbound peers");
        p2p_addr = format!("127.0.0.1:{}", p2p_addr.rsplit(':').next().unwrap_or("0"));
    }
    let listen = match net.listen(&p2p_addr) {
        Ok(a) => {
            eprintln!("z0d: P2P on {a} (encrypted transport v{})", z0_node::transport::PROTOCOL_VERSION);
            a
        }
        Err(e) => fail(format!("P2P listen {p2p_addr} failed: {e}")),
    };
    let mut seeds = net_args.seeds;
    seeds.extend(config.seed_targets().unwrap_or_else(|e| fail(e)));
    let me = net.identity().fingerprint();
    let known_seeds = network.seed_nodes().iter().filter_map(|s| PeerTarget::parse(s).ok());
    if seeds.iter().cloned().chain(known_seeds).any(|t| t.pin == Some(me)) {
        // Dev networks rotate sooner, so that a local test network shows it.
        let linger = if network == Profile::Dev { std::time::Duration::from_secs(300) } else { z0_node::seeding::LINGER };
        eprintln!("z0d: this node is a seed: inbound peers held {} min are let go once in step with the chain", linger.as_secs() / 60);
        net.rotate_as_seed(linger);
    }
    let mut discovery = Discovery { local: network == Profile::Dev, ..Discovery::default() };
    discovery.enabled = !net_args.no_discovery && config.discovery.unwrap_or(true);
    if let Some(n) = net_args.outbound.or(config.outbound) {
        discovery.target_outbound = n.clamp(1, 32);
    }
    discovery.settled_outbound = net_args.outbound_settled.unwrap_or(discovery.target_outbound);
    // Behind a proxy nothing is advertised, and a name given is not even looked up.
    let advertise = net_args.advertise.or(config.advertise.clone());
    if proxied && advertise.as_deref().is_some_and(|a| a != "off" && a != "auto") {
        eprintln!("z0d: outbound peers go through a proxy: this node does not advertise its address");
    }
    discovery.advertise = match advertise.as_deref() {
        _ if proxied => Advertise::Off,
        None | Some("auto") if listen.ip().is_loopback() => Advertise::Off,
        None | Some("auto") => Advertise::Auto,
        Some("off") => Advertise::Off,
        Some(hp) => Advertise::Fixed(
            std::net::ToSocketAddrs::to_socket_addrs(hp).ok().and_then(|mut a| a.next()).unwrap_or_else(|| fail(format!("--advertise {hp}: not host:port"))),
        ),
    };
    net.set_discovery(discovery);
    if discovery.enabled {
        net.set_book_path(dir.join(z0_node::addrbook::ADDR_FILE));
        eprintln!(
            "z0d: peer discovery on: {} outbound peers from {} known addresses, one of {} seeds; address {}",
            discovery.target_outbound,
            net.address_count(),
            seeds.len(),
            match discovery.advertise {
                Advertise::Off => "not advertised".to_string(),
                Advertise::Auto => "advertised once a peer reaches this node".to_string(),
                Advertise::Fixed(a) => format!("{a} advertised once a peer reaches it"),
            }
        );
        net.discover(seeds);
    } else {
        eprintln!("z0d: peer discovery off: only the configured peers{}", if seeds.is_empty() { "" } else { " and seeds" });
        peers.extend(seeds);
    }
    if maps_port(net_args.upnp || config.upnp == Some(true), proxied, listen, discovery.advertise) {
        let net = net.clone();
        std::thread::spawn(move || keep_port_mapped(&net, listen.port()));
    }
    if !peers.is_empty() {
        let shown: Vec<String> = peers.iter().map(|p| if p.pin.is_some() { format!("{} (pinned)", p.addr) } else { p.addr.clone() }).collect();
        eprintln!("z0d: keeping peers connected: {}", shown.join(", "));
        net.maintain_peers(peers, std::time::Duration::from_secs(15));
    }
    if let Some(addr) = &public.addr {
        let mut cfg = public_rpc::PublicRpcConfig::for_node(&lock_node(&node));
        cfg.trust_proxy = public.trust_proxy;
        if let Some(m) = public.max_request_mib {
            cfg.max_request = m << 20;
        }
        if let Some(r) = public.rate {
            cfg.rate_per_sec = r;
            cfg.burst = (r * 4.0).max(40.0);
        }
        match public_rpc::spawn(node.clone(), addr, cfg.clone(), Some(net.clone())) {
            Ok(p) => eprintln!(
                "z0d: PUBLIC light-wallet RPC on http://{} (no token; {} methods; {} req/s per client; requests up to {} MiB{})",
                p.addr,
                public_rpc::PUBLIC_METHODS.len(),
                cfg.rate_per_sec,
                cfg.max_request >> 20,
                if cfg.trust_proxy { "; client address from X-Forwarded-For on loopback" } else { "" }
            ),
            Err(e) => fail(format!("public RPC listen {addr} failed: {e}")),
        }
    }
    {
        let (node, net) = (node.clone(), net.clone());
        use z0_node::signals::say;
        z0_node::signals::on_stop(move || {
            net.shutdown();
            // After a panic under the lock the state may be half updated: no checkpoint of it.
            let sound = !node.is_poisoned();
            let mut held = node.lock().unwrap_or_else(|e| e.into_inner());
            match sound.then(|| held.checkpoint_at_stop()) {
                Some(Ok(true)) => say(format_args!("checkpoint written at height {}", held.height())),
                Some(Ok(false)) => {}
                Some(Err(e)) => say(format_args!("checkpoint not written: {e}")),
                None => say(format_args!("checkpoint not written: the node stopped on an error")),
            }
            say(format_args!("stopped"));
            std::process::exit(0);
        });
    }
    start_voter(&dir, &rpc_addr, &token_path, voter);
    let ready = format!("z0d: RPC on http://{rpc_addr} (token in {})", token_path.display());
    eprintln!("{ready}");
    if parent_stdin {
        z0_node::logfile::keep_small(ready);
    }
    if let Err(e) = rpc::serve_with(node, &rpc_addr, token, Some(net)) {
        fail(format!("RPC server failed: {e}"));
    }
}

/// Peer discovery options (`z0_node::p2p` discovery).
#[derive(Default)]
struct NetArgs {
    seeds: Vec<PeerTarget>,
    no_discovery: bool,
    upnp: bool,
    outbound: Option<usize>,
    outbound_settled: Option<usize>,
    advertise: Option<String>,
    archive: bool,
    prune_depth: Option<u64>,
    epoch_roots: bool,
    epoch_threads: Option<usize>,
    epoch_force: bool,
}

/// `--voter` options.
#[derive(Default)]
struct VoterArgs {
    address: Option<String>,
    listen: Option<String>,
    setup: Option<PathBuf>,
}

/// Where the voter answers by default: on all interfaces when the wallet reaches it at a
/// public address, on loopback when that address is local.
fn voter_listen(address: &str, port: &str) -> String {
    let host = address.rsplit_once(':').map_or(address, |(h, _)| h).trim_matches(|c| c == '[' || c == ']');
    let local = host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
    if local { format!("127.0.0.1:{port}") } else { format!("0.0.0.0:{port}") }
}

/// Run z0-voter from this binary's directory against this node, and start it again when it
/// stops. It exits with z0d.
fn start_voter(dir: &Path, rpc_addr: &str, token_path: &Path, args: VoterArgs) {
    let Some(address) = args.address else {
        if args.setup.is_some() || args.listen.is_some() {
            fail("--voter-setup and --voter-listen need --voter host:port".into());
        }
        return;
    };
    let port = address.rsplit_once(':').map(|(_, p)| p).filter(|p| p.parse::<u16>().is_ok()).unwrap_or_else(|| fail("--voter needs host:port".into()));
    let listen = args.listen.unwrap_or_else(|| voter_listen(&address, port));
    let exe = std::env::current_exe().unwrap_or_else(|e| fail(format!("--voter: {e}")));
    let bin = exe.with_file_name(format!("z0-voter{}", std::env::consts::EXE_SUFFIX));
    if !bin.exists() {
        fail(format!("--voter: {} not found", bin.display()));
    }
    let vdir = dir.join("voter");
    let voter = |cmd: &[&str]| -> String {
        let out = std::process::Command::new(&bin).arg("--dir").arg(&vdir).args(cmd).output().unwrap_or_else(|e| fail(format!("--voter: {e}")));
        if !out.status.success() {
            fail(format!("--voter: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    match setup_to_import(args.setup.as_deref(), vdir.join("voter.key").exists()) {
        Ok(Some(f)) => {
            voter(&["import", &f.display().to_string()]);
        }
        Ok(None) => {}
        Err(e) => fail(e),
    }
    let created = !vdir.join("voter.key").exists();
    if created {
        voter(&["init", "--address", &address]);
    }
    let code = voter(&["code", "--address", &address]);
    let node = match rpc_addr.rsplit_once(':') {
        Some((h, p)) if h == "0.0.0.0" || h == "[::]" => format!("http://127.0.0.1:{p}"),
        _ => format!("http://{rpc_addr}"),
    };
    eprintln!("z0d: voter in {} answering on {listen}; {}", vdir.display(), pairing_note(&code, created, &vdir));
    let (token, pid) = (token_path.to_path_buf(), std::process::id().to_string());
    std::thread::Builder::new()
        .name("voter".into())
        .spawn(move || loop {
            let started = std::time::Instant::now();
            // The child watches its standard input: the pipe closes when z0d ends, on every OS.
            let run = std::process::Command::new(&bin)
                .arg("--dir")
                .arg(&vdir)
                .args(["run", "--node", &node, "--listen", &listen, "--parent-pid", &pid, "--parent-stdin", "--token-file"])
                .arg(&token)
                .stdin(std::process::Stdio::piped())
                .spawn()
                .and_then(|mut child| {
                    let _pipe = child.stdin.take();
                    child.wait()
                });
            match run {
                Ok(s) => eprintln!("z0d: voter stopped ({s})"),
                Err(e) => eprintln!("z0d: voter: {e}"),
            }
            let pause = if started.elapsed() < std::time::Duration::from_secs(60) { 30 } else { 2 };
            std::thread::sleep(std::time::Duration::from_secs(pause));
        })
        .unwrap_or_else(|e| fail(format!("--voter: {e}")));
}

/// What a `--voter` start says about the pairing: the whole code, which carries the pairing
/// secret, only when the voter key was just made; on later starts the voter's fingerprint and
/// how to print the code again.
fn pairing_note(code: &str, created: bool, dir: &Path) -> String {
    if created {
        return format!("pairing code {code}");
    }
    let mut parts: Vec<&str> = code.split(':').collect();
    if parts.last().is_some_and(|s| s.len() == 80) {
        parts.pop();
    }
    let fingerprint = parts.last().copied().unwrap_or_default();
    format!("voter fingerprint {fingerprint}; `z0-voter --dir {} code --address <host:port>` prints the pairing code", dir.display())
}

/// The `--voter-setup` file to import on this start. `z0-voter import` removes the file, so on a
/// later start with the same options a voter that holds a key just keeps it.
fn setup_to_import(setup: Option<&Path>, has_key: bool) -> Result<Option<&Path>, String> {
    match setup {
        Some(f) if f.exists() => Ok(Some(f)),
        Some(f) if has_key => {
            eprintln!("z0d: --voter-setup {}: already taken, the voter keeps its key", f.display());
            Ok(None)
        }
        Some(f) => Err(format!("--voter-setup: {} not found", f.display())),
        None => Ok(None),
    }
}

/// `--public-rpc` options (`z0_node::public_rpc`).
#[derive(Default)]
struct PublicArgs {
    addr: Option<String>,
    trust_proxy: bool,
    max_request_mib: Option<u64>,
    rate: Option<f64>,
}

/// Whether to ask the router to open the P2P port: only when asked for, never with a proxy,
/// and only for a node that listens beyond loopback and advertises its address.
fn maps_port(asked: bool, proxied: bool, listen: std::net::SocketAddr, advertise: Advertise) -> bool {
    asked && !proxied && !listen.ip().is_loopback() && advertise != Advertise::Off
}

/// Keeps the P2P port open on the router while the node runs: leased for an hour, renewed
/// every half hour. Not through a VPN, where it would publish the home address the VPN hides.
/// The router's public address is only taken once a peer saw this node at it.
fn keep_port_mapped(net: &Network, port: u16) {
    use std::time::{Duration, Instant};
    use z0_node::portmap;
    let base = net.discovery();
    let mut mapped: Option<(portmap::Mapping, Instant)> = None;
    let (mut tunnel, mut checked): (Option<String>, Option<Instant>) = (None, None);
    let mut said = String::new();
    loop {
        if checked.is_none_or(|t| t.elapsed() >= Duration::from_secs(300)) {
            tunnel = portmap::tunnel();
            checked = Some(Instant::now());
        }
        let seen = net.seen_ip();
        let why = match (&tunnel, &mapped) {
            (Some(t), _) => Some(format!("the default route goes through {t}")),
            (None, Some((m, _))) if portmap::hides_this_node(m.external_ip, seen) => {
                Some(format!("peers see this node at {}, not at the router's address", seen.map(|s| s.to_string()).unwrap_or_default()))
            }
            _ => None,
        };
        if let Some(why) = why {
            if mapped.take().is_some() {
                portmap::release();
                let mut d = net.discovery();
                (d.external_port, d.external_ip) = (base.external_port, base.external_ip);
                net.set_discovery(d);
            }
            if why != said {
                eprintln!("z0d: no port mapping, the node looks to be behind a VPN: {why}");
                said = why;
            }
            std::thread::sleep(Duration::from_secs(60));
            continue;
        }
        said.clear();
        if mapped.as_ref().is_none_or(|(_, at)| at.elapsed() >= Duration::from_secs(1800)) {
            match portmap::map(port, Duration::from_secs(3600)) {
                Some(m) => {
                    if mapped.as_ref().is_none_or(|(o, _)| *o != m) {
                        eprintln!("z0d: router opened port {} ({})", m.external_port, m.how);
                    }
                    portmap::hold(m.clone(), port);
                    mapped = Some((m, Instant::now()));
                }
                None => {
                    eprintln!("z0d: no router answered a port mapping request (UPnP, NAT-PMP)");
                    mapped = None;
                    std::thread::sleep(Duration::from_secs(1800));
                    continue;
                }
            }
        }
        if let Some((m, _)) = &mapped {
            let ip = m.external_ip.map(std::net::IpAddr::V4).filter(|ip| seen == Some(*ip));
            let mut d = net.discovery();
            if d.external_port != Some(m.external_port) || d.external_ip != ip {
                (d.external_port, d.external_ip) = (Some(m.external_port), ip);
                net.set_discovery(d);
            }
        }
        std::thread::sleep(Duration::from_secs(60));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_port_is_mapped_only_when_asked_and_never_through_a_proxy() {
        let open: std::net::SocketAddr = "0.0.0.0:9931".parse().unwrap();
        assert!(maps_port(true, false, open, Advertise::Auto));
        assert!(!maps_port(false, false, open, Advertise::Auto), "not without the opt-in");
        assert!(!maps_port(true, true, open, Advertise::Auto), "never with a proxy");
        assert!(!maps_port(true, false, "127.0.0.1:9931".parse().unwrap(), Advertise::Auto));
        assert!(!maps_port(true, false, open, Advertise::Off));
    }

    #[test]
    fn a_setup_file_already_taken_does_not_stop_a_restart() {
        let d = std::env::temp_dir().join(format!("z0d-voter-setup-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("setup.json");
        std::fs::write(&f, b"{}").unwrap();
        assert_eq!(setup_to_import(Some(&f), false), Ok(Some(f.as_path())));
        assert_eq!(setup_to_import(Some(&f), true), Ok(Some(f.as_path())));
        std::fs::remove_file(&f).unwrap();
        assert_eq!(setup_to_import(Some(&f), true), Ok(None));
        assert!(setup_to_import(Some(&f), false).is_err());
        assert_eq!(setup_to_import(None, false), Ok(None));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn the_pairing_secret_is_printed_only_when_the_voter_key_is_made() {
        let fp = "00112233445566778899aabbccddeeff";
        let code = format!("z0v1:203.0.113.5:39771:{fp}:{}", "ab".repeat(40));
        let dir = Path::new("z0-data/voter");
        assert_eq!(pairing_note(&code, true, dir), format!("pairing code {code}"));
        let later = pairing_note(&code, false, dir);
        assert!(later.starts_with(&format!("voter fingerprint {fp};")) && later.contains("z0-voter --dir z0-data/voter code"), "{later}");
        assert!(!later.contains(&"ab".repeat(40)), "{later}");
        assert!(pairing_note(&format!("z0v1:[::1]:39771:{fp}"), false, dir).starts_with(&format!("voter fingerprint {fp};")));
    }

    #[test]
    fn a_voter_at_a_public_address_answers_on_every_interface() {
        assert_eq!(voter_listen("203.0.113.5:39771", "39771"), "0.0.0.0:39771");
        assert_eq!(voter_listen("voter.example.org:39771", "39771"), "0.0.0.0:39771");
        assert_eq!(voter_listen("127.0.0.1:39771", "39771"), "127.0.0.1:39771");
        assert_eq!(voter_listen("localhost:39771", "39771"), "127.0.0.1:39771");
        assert_eq!(voter_listen("[::1]:39771", "39771"), "127.0.0.1:39771");
    }
}
