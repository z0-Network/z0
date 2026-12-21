//! z0-voter: finality votes with weekly session keys it makes itself. It holds no bond secret
//! and no coins; the paired wallet registers the keys' public halves each week. Being offline
//! only loses votes. Runs on 1 vCPU and well under 1 GB next to the staker's own z0d, on its
//! own or started by `z0d --voter`.
//!
//! `run` answers key requests on 127.0.0.1 unless `--listen` names another address, and only
//! requests signed with a pairing secret from one of its codes.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::{Parser, Subcommand};
use serde_json::{json, Value};

use z0_wallet::voter::{serve, KeyRequest, PairingCode, PairingFile, Voter, VoterKey, VoterSetup};
use z0_wallet::{HttpNode, NodeRpc, WalletError};

#[derive(Parser)]
#[command(name = "z0-voter", version, about = "z0 voter: weekly finality votes without bond secrets")]
struct Cli {
    /// Data directory (voter.key, voter.json, votes).
    #[arg(long, env = "Z0_VOTER_DIR", default_value = "z0-voter")]
    dir: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create the voter key and print the pairing code for `address`.
    Init {
        /// host:port at which the wallet reaches this voter.
        #[arg(long)]
        address: String,
    },
    /// Print the pairing code for `address`.
    Code {
        #[arg(long)]
        address: String,
    },
    /// Write a pairing file for `address` (instead of the code).
    PairingFile {
        #[arg(long)]
        address: String,
        out: PathBuf,
    },
    /// Take the voter key from a setup file the wallet made, then remove the file.
    Import { setup: PathBuf },
    /// Answer a key request file from the wallet, when it cannot reach the voter.
    Answer { request: PathBuf, out: PathBuf },
    /// Vote, and answer the wallet's key requests on `listen`.
    Run {
        /// z0d RPC URL (the staker's own node).
        #[arg(long, default_value = "http://127.0.0.1:9930")]
        node: String,
        /// z0d RPC token file.
        #[arg(long, default_value = "z0-data/rpc-token")]
        token_file: PathBuf,
        /// Address for key requests (give 0.0.0.0:39771 to take them from other machines).
        #[arg(long, default_value = "127.0.0.1:39771")]
        listen: String,
        /// Seconds between votes.
        #[arg(long, default_value_t = 10)]
        poll: u64,
        /// Stop when this process ends (set by z0d).
        #[arg(long, hide = true)]
        parent_pid: Option<u32>,
        /// Stop when standard input closes (set by z0d, which holds the other end).
        #[arg(long, hide = true)]
        parent_stdin: bool,
    },
}

fn code(dir: &std::path::Path, address: &str) -> Result<PairingCode, WalletError> {
    let k = VoterKey::open(&dir.join("voter.key"))?;
    Ok(PairingCode { address: address.to_string(), fingerprint: k.fingerprint()?, secret: Some(k.pairing(address)) })
}

fn run(cli: &Cli) -> Result<(), WalletError> {
    match &cli.cmd {
        Cmd::Init { address } => {
            std::fs::create_dir_all(&cli.dir)?;
            VoterKey::create(&cli.dir.join("voter.key"))?;
            println!("{}", code(&cli.dir, address)?);
        }
        Cmd::Code { address } => println!("{}", code(&cli.dir, address)?),
        Cmd::Import { setup } => {
            let code = VoterSetup::read(setup)?.install(&cli.dir)?;
            std::fs::remove_file(setup)?;
            println!("{code}");
        }
        Cmd::PairingFile { address, out } => {
            let k = VoterKey::open(&cli.dir.join("voter.key"))?;
            let f = PairingFile::for_voter(&k, address)?;
            std::fs::write(out, serde_json::to_vec_pretty(&f).expect("pairing file serializes"))?;
        }
        Cmd::Answer { request, out } => {
            let req: KeyRequest = serde_json::from_slice(&std::fs::read(request)?).map_err(|e| WalletError::Format(format!("request: {e}")))?;
            let mut v = Voter::open(&cli.dir, None)?;
            let a = v.answer(&req, None)?;
            std::fs::write(out, serde_json::to_vec_pretty(&a).expect("answer serializes"))?;
        }
        Cmd::Run { node, token_file, listen, poll, parent_pid, parent_stdin } => {
            let parent_gone = Arc::new(AtomicBool::new(false));
            if *parent_stdin {
                let gone = parent_gone.clone();
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut std::io::stdin(), &mut std::io::sink());
                    gone.store(true, Ordering::SeqCst);
                });
            }
            let alive = || !parent_gone.load(Ordering::SeqCst) && parent_pid.is_none_or(parent_alive);
            let (mut rpc, info) = loop {
                let token = std::fs::read_to_string(token_file).unwrap_or_default();
                let mut rpc = HttpNode::new(node, token.trim());
                match z0_wallet::node::node_info(&mut rpc) {
                    Ok(info) => break (rpc, info),
                    Err(e) if alive() => {
                        eprintln!("waiting for z0d at {node}: {e}");
                        std::thread::sleep(Duration::from_secs(10));
                    }
                    Err(e) => return Err(e),
                }
            };
            let voter = Arc::new(Mutex::new(Voter::open(&cli.dir, Some(info.chain_id))?));
            let next_week = Arc::new(AtomicU64::new(0));
            let at = serve(listen, voter.clone(), next_week.clone())?;
            println!("answering key requests on {at}");
            while alive() {
                if let Ok(f) = rpc.call("getfinality", json!({})) {
                    let w = f.get("weekly").and_then(|w| w.get("registration")).and_then(|r| r.get("week")).and_then(Value::as_u64).unwrap_or(0);
                    next_week.store(w, Ordering::Relaxed);
                }
                match voter.lock().unwrap().step(&mut rpc) {
                    Ok(done) => {
                        for (k, status) in done.iter().filter(|(_, s)| s != "pending") {
                            println!("key {k}: {status}");
                        }
                    }
                    Err(e) => eprintln!("vote: {e}"),
                }
                std::thread::sleep(Duration::from_secs((*poll).max(1)));
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn parent_alive(pid: u32) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

#[cfg(not(target_os = "linux"))]
fn parent_alive(_pid: u32) -> bool {
    true
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("z0-voter: {e}");
            ExitCode::FAILURE
        }
    }
}
