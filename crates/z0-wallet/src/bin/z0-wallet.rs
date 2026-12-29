//! z0-wallet: command-line shell over the `z0_wallet` core.
//!
//! Passphrase: every command needs it, because the wallet file is encrypted at rest (format
//! version 2: only the network and KDF header are plaintext). It is read from the environment
//! variable named by `--passphrase-env` (default `Z0_WALLET_PASSPHRASE`) or from
//! `--passphrase-file`. There is no interactive prompt yet; the passphrase is never printed or
//! logged. `address`, `sync`, `balance`, `notes` and `pending` decrypt only the wallet data;
//! `receive`, `send` and `backup` also unseal the spending keys. A version 1 file is upgraded
//! on first open (the message is printed to stderr). `send` runs the external OpenVM prover
//! (`--prover`, `--openvm-toml`, `--vmexe` or `Z0_PROVER`, `Z0_OPENVM_TOML`, `Z0_VMEXE`); see
//! docs/wallet.md "Send".
//!
//! Staking (private on main and test, which verify zero-knowledge stake proofs):
//! `stake --amount` splits any amount into bonds and creates them
//! (or `stake --denomination` one bond from one note of exactly denomination + fee), `bonds`
//! lists them, `unstake` ends open-ended bonds (stake statement v3: the funds return 7 epochs
//! after the request's epoch) or exits a fixed-term one at unlock + 7, `withdraw` exits every
//! bond that is ready, `recover-bonds` re-finds bonds after a restore, and `staking-daemon`
//! attests and claims automatically (foreground).

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[path = "z0-wallet-cli/extra.rs"]
mod extra;
use zeroize::Zeroizing;

use z0_wallet::send::resolve_recipient;
use z0_wallet::stake::{self, DEV_NATIVE_NOTICE, PROOF_NOTICE};
use z0_wallet::stake_daemon::{DaemonConfig, StakingDaemon};
use z0_wallet::store::{refuse_existing, write_private};
use z0_wallet::{
    format_amount, is_standard_fee, parse_amount, parse_fee, prove, receive, sync, check_suite, AddressBook, BackupFile, KdfParams,
    NoteRole, Pa2Config, ProverConfig, SendRequest, Wallet, WalletError, FEE_TIERS,
};

/// z0d RPC endpoint.
#[derive(clap::Args)]
pub(crate) struct NodeOpts {
    /// z0d RPC URL.
    #[arg(long, default_value = "http://127.0.0.1:9930")]
    pub(crate) node: String,
    /// z0d RPC token file (`<data_dir>/rpc-token`).
    #[arg(long, default_value = "z0-data/rpc-token")]
    pub(crate) token_file: PathBuf,
    /// Light mode: a public node (`z0d --public-rpc`, e.g. https://node.example); repeat it for
    /// failover. Replaces --node and --token-file. Keys and scanning stay local.
    #[arg(long = "public-node", value_name = "URL")]
    pub(crate) public_nodes: Vec<String>,
    /// Light mode: the directory with the network's genesis.json (a dev network: network.json).
    /// With it the wallet checks the header chain, the proof of work and every block of the
    /// public nodes itself instead of trusting them.
    #[arg(long, value_name = "DIR", env = "Z0_NETWORK_DIR")]
    pub(crate) network_dir: Option<PathBuf>,
}

impl NodeOpts {
    /// The node client: the public nodes when given, else the own node with its token.
    pub(crate) fn connect(&self) -> Result<z0_wallet::NodeClient, WalletError> {
        let choice = match self.public_nodes.is_empty() {
            true => z0_wallet::NodeChoice::Own { url: self.node.clone(), token_file: self.token_file.clone() },
            false => z0_wallet::NodeChoice::Public { urls: self.public_nodes.clone() },
        };
        let rules = match &self.network_dir {
            Some(dir) if !self.public_nodes.is_empty() => Some(z0_wallet::headers::LightRules::load(dir)?),
            _ => None,
        };
        z0_wallet::light::connect_checked(&choice, None, rules)
    }
}

/// Which address a new wallet gets. Main and test: the form their rules fix (note version 3,
/// pa2-d2-pqzk binding), whatever the node lists; other forms are refused. A dev network: the
/// node's form (`getinfo.note_version`, `getpaymentsuites`), else version 2.
#[derive(clap::Args)]
pub(crate) struct FormOpts {
    /// Note version: 2 (dev networks), or 3 (subaddresses by tag, short addresses, burns).
    /// Default: the network's.
    #[arg(long, value_parser = clap::value_parser!(u16).range(2..=3))]
    pub(crate) note_version: Option<u16>,
    /// The payment-air prover (`pa2-prover`) that computes the owner key binding of a note
    /// version 3 address on a `pa2-d2...` suite. Default: Z0_PA2_PROVER, else `pa2-prover`
    /// beside this program or on PATH.
    #[arg(long)]
    pub(crate) binding_prover: Option<PathBuf>,
    /// The suite kind of that binding (`getpaymentsuites` on the node), e.g. pa2-d2-pqzk.
    /// Default: the network's.
    #[arg(long)]
    pub(crate) binding_kind: Option<String>,
}

impl FormOpts {
    /// The note version and, for a d2 binding, the prover and suite kind of a new wallet on
    /// `network`.
    fn resolve(&self, network: &str, node: &NodeOpts) -> Result<(u16, Option<(PathBuf, String)>), WalletError> {
        let mut rpc = node.connect().ok();
        let (theirs, kind) = z0_wallet::node::new_wallet_form(network, rpc.as_mut().map(|r| r as &mut dyn z0_wallet::NodeRpc))?;
        if let Some(fixed) = z0_wallet::AddressForm::fixed_for(network) {
            let asked = z0_wallet::AddressForm { note_version: self.note_version.unwrap_or(fixed.note_version), binding: self.binding_kind.clone().or(fixed.binding.clone()) };
            if asked != fixed {
                return Err(WalletError::Format(format!("{network} addresses have {fixed}, fixed by its rules; {asked} would be another address for the same words")));
            }
        }
        let version = self.note_version.unwrap_or(theirs);
        if !(2..=3).contains(&version) {
            return Err(WalletError::Format(format!("{network} makes note version {version} notes, which this wallet cannot make addresses for")));
        }
        if version != theirs {
            eprintln!("warning: {network} makes note version {theirs} notes; a note version {version} address cannot be paid there");
        }
        if version == 2 {
            if self.binding_prover.is_some() || self.binding_kind.is_some() {
                return Err(WalletError::Format("--binding-prover and --binding-kind are for note version 3".into()));
            }
            return Ok((2, None));
        }
        let Some(kind) = self.binding_kind.clone().or(kind) else {
            if self.binding_prover.is_some() {
                return Err(WalletError::Format(format!("--binding-prover needs --binding-kind: the node names no pa2-d2 suite for {network}")));
            }
            return Ok((3, None));
        };
        let exe = self.binding_prover.clone().or_else(z0_wallet::prover::find_pa2_prover).ok_or_else(|| {
            WalletError::Format(format!(
                "a note version 3 address on {network} carries the owner binding of {kind}, which the payment prover computes, and no pa2-prover was found: give --binding-prover <path to pa2-prover> or set Z0_PA2_PROVER"
            ))
        })?;
        Ok((3, Some((exe, kind))))
    }

    /// Run `f` with the capability form of a new wallet on `network`.
    pub(crate) fn with<T>(&self, network: &str, node: &NodeOpts, f: impl FnOnce(z0_wallet::CapabilityForm<'_>) -> Result<T, WalletError>) -> Result<T, WalletError> {
        match self.resolve(network, node)? {
            (3, Some((exe, kind))) => f(z0_wallet::CapabilityForm::V3(Some((&kind, &|pk: &[u8]| z0_wallet::prover::owner_binding(&exe, &kind, pk))))),
            (3, None) => f(z0_wallet::CapabilityForm::V3(None)),
            (2, None) => f(z0_wallet::CapabilityForm::V2),
            (v, _) => Err(WalletError::Format(format!("no address form for note version {v}"))),
        }
    }
}

/// The external OpenVM prover (pipeline/prover) and the pinned guest.
#[derive(clap::Args)]
struct ProverOpts {
    /// `z0-openvm-prover` executable.
    #[arg(long, env = "Z0_PROVER")]
    prover: Option<PathBuf>,
    /// The guest's `openvm.toml`.
    #[arg(long, env = "Z0_OPENVM_TOML")]
    openvm_toml: Option<PathBuf>,
    /// The pinned guest program (`z0-openvm-payment-guest.vmexe`).
    #[arg(long, env = "Z0_VMEXE")]
    vmexe: Option<PathBuf>,
    /// Run the prover at normal priority instead of `nice -n 10`.
    #[arg(long)]
    no_nice: bool,
    /// Prove with the payment-air prover (`pa2-prover`) for a payment suite >= 2 instead of the
    /// OpenVM prover (then --prover/--openvm-toml/--vmexe are not needed).
    #[arg(long, env = "Z0_PA2_PROVER")]
    pa2_prover: Option<PathBuf>,
    /// Payment suite id of the payment-air prover (network.json `payment_suites`).
    #[arg(long, env = "Z0_PA2_SUITE", default_value_t = 2)]
    pa2_suite: u16,
    /// Suite kind, as the node names it: `pa2-d2-pqzk` (mainnet, zero-knowledge), `pa2-v1-pqzk`,
    /// or on dev networks the upstream `pa2-v1` / `pa2-d2`. It must be a kind the `pa2-prover`
    /// build proves.
    #[arg(long, env = "Z0_PA2_KIND", default_value = "pa2-d2-pqzk")]
    pa2_kind: String,
    /// The suite's key directory (manifest.txt + verifying keys, as pinned by the node).
    #[arg(long, env = "Z0_PA2_KEYS")]
    pa2_keys: Option<PathBuf>,
    /// SHA3-512 of the key manifest (compared with the node's pin before proving).
    #[arg(long, env = "Z0_PA2_MANIFEST")]
    pa2_manifest: Option<String>,
    /// Proving-key cache directory (default: <keys>/../pa2-cache).
    #[arg(long, env = "Z0_PA2_CACHE")]
    pa2_cache: Option<PathBuf>,
    /// This machine's prover slot: an exclusive lock file (`flock`) shared by every prover here.
    /// Taken before the witness is built and held while proving, so waiting for another proof
    /// never ages the witness. The prover itself must not take the same lock.
    #[arg(long, env = "Z0_PROVER_SLOT")]
    prover_slot: Option<PathBuf>,
    /// Memory the payment-air prover may use, in GiB (default: what the system has available).
    /// A payment or merge whose shape needs more is made in steps with smaller shapes.
    #[arg(long, env = "Z0_PROVER_MEMORY_GIB")]
    prover_memory_gib: Option<f64>,
}

/// The external OpenVM prover and the pinned stake guests (staking P2), used when the node
/// verifies OpenVM stake proofs (`getstakinginfo.verifier = "openvm"`). Not needed for a
/// dev-native node.
#[derive(clap::Args)]
struct StakeProverOpts {
    /// `z0-openvm-prover` executable.
    #[arg(long, env = "Z0_PROVER")]
    prover: Option<PathBuf>,
    /// The guests' `openvm.toml` (the same VM config for both).
    #[arg(long, env = "Z0_OPENVM_TOML")]
    openvm_toml: Option<PathBuf>,
    /// The pinned bond guest (`z0-openvm-bond-guest.vmexe`): bond creation and exit.
    #[arg(long, env = "Z0_BOND_VMEXE")]
    bond_vmexe: Option<PathBuf>,
    /// The pinned stake guest (`z0-openvm-stake-guest.vmexe`): attestation + claim.
    #[arg(long, env = "Z0_STAKE_VMEXE")]
    stake_vmexe: Option<PathBuf>,
    /// Run the prover at normal priority instead of `nice -n 10`.
    #[arg(long)]
    no_nice: bool,
    /// Prove with the stake-air prover (`sa2-prover`, CPU) for a stake suite >= 2 instead of the
    /// OpenVM guests (then --prover/--openvm-toml/--bond-vmexe/--stake-vmexe are not needed).
    #[arg(long, env = "Z0_SA2_PROVER")]
    sa2_prover: Option<PathBuf>,
    /// Stake suite id of the stake-air prover (network.json `stake_suites`).
    #[arg(long, env = "Z0_SA2_SUITE", default_value_t = 2)]
    sa2_suite: u16,
    /// The suite's key directory (manifest.txt + verifying keys, as pinned by the node).
    #[arg(long, env = "Z0_SA2_KEYS")]
    sa2_keys: Option<PathBuf>,
    /// SHA3-512 of the key manifest (default: computed from <keys>/manifest.txt); compared with
    /// the node's pin before proving.
    #[arg(long, env = "Z0_SA2_MANIFEST")]
    sa2_manifest: Option<String>,
    /// Proving-key cache directory (default: <keys>/../sa2-cache).
    #[arg(long, env = "Z0_SA2_CACHE")]
    sa2_cache: Option<PathBuf>,
    /// This machine's prover slot (exclusive `flock` lock file), taken before a stake witness is
    /// built and held while proving. The prover itself must not take the same lock.
    #[arg(long, env = "Z0_PROVER_SLOT")]
    prover_slot: Option<PathBuf>,
    /// A bond creation must be mined in the epoch it is made for: with fewer than this many
    /// blocks left in the epoch, the wallet waits for the next epoch and makes it for that one.
    #[arg(long, default_value_t = 30)]
    epoch_margin: u64,
    /// Build a new witness and prove again when fewer than this many blocks of the node's
    /// reference window (`payment_window`: 240 on the dev profile) would be left when the proof
    /// is done.
    #[arg(long, default_value_t = 40)]
    window_margin: u64,
}

/// The payment prover of `stake --amount` (the self-payments that make the exact notes); the
/// `--prover`, `--openvm-toml`, `--no-nice` and `--prover-slot` of the stake prover are shared.
#[derive(clap::Args)]
struct PayProverOpts {
    /// The pinned payment guest (`z0-openvm-payment-guest.vmexe`).
    #[arg(long, env = "Z0_VMEXE")]
    vmexe: Option<PathBuf>,
    /// The payment-air prover (`pa2-prover`) for a payment suite >= 2.
    #[arg(long, env = "Z0_PA2_PROVER")]
    pa2_prover: Option<PathBuf>,
    #[arg(long, env = "Z0_PA2_SUITE", default_value_t = 2)]
    pa2_suite: u16,
    #[arg(long, env = "Z0_PA2_KIND", default_value = "pa2-v1")]
    pa2_kind: String,
    #[arg(long, env = "Z0_PA2_KEYS")]
    pa2_keys: Option<PathBuf>,
    #[arg(long, env = "Z0_PA2_MANIFEST")]
    pa2_manifest: Option<String>,
    #[arg(long, env = "Z0_PA2_CACHE")]
    pa2_cache: Option<PathBuf>,
}

impl PayProverOpts {
    fn with(&self, s: &StakeProverOpts) -> ProverOpts {
        ProverOpts {
            prover: s.prover.clone(),
            openvm_toml: s.openvm_toml.clone(),
            vmexe: self.vmexe.clone(),
            no_nice: s.no_nice,
            pa2_prover: self.pa2_prover.clone(),
            pa2_suite: self.pa2_suite,
            pa2_kind: self.pa2_kind.clone(),
            pa2_keys: self.pa2_keys.clone(),
            pa2_manifest: self.pa2_manifest.clone(),
            pa2_cache: self.pa2_cache.clone(),
            prover_slot: s.prover_slot.clone(),
            prover_memory_gib: None,
        }
    }
}

impl StakeProverOpts {
    /// When stake witnesses are built and proofs submitted ([`stake::StakeTiming`]).
    fn timing(&self) -> stake::StakeTiming {
        stake::StakeTiming { epoch_margin: self.epoch_margin, window_margin: self.window_margin, ..Default::default() }
    }

    /// The stake-air prover when `--sa2-prover` is given; otherwise `None` unless all four OpenVM
    /// paths are given (a dev-native node needs none).
    fn config(&self) -> Option<z0_wallet::stake_prover::StakeProver> {
        let slot = z0_wallet::prover_slot::ProverSlot { path: self.prover_slot.clone() };
        let nice = |p: z0_wallet::stake_prover::StakeProver| (if self.no_nice { p.with_nice(None) } else { p }).with_slot(slot.clone());
        if let Some(exe) = &self.sa2_prover {
            let keys = self.sa2_keys.clone().unwrap_or_default();
            let manifest = self.sa2_manifest.clone().unwrap_or_else(|| {
                use sha3::{Digest, Sha3_512};
                std::fs::read(keys.join("manifest.txt")).map(|m| hex::encode(Sha3_512::digest(&m))).unwrap_or_default()
            });
            let cache = self.sa2_cache.clone().unwrap_or_else(|| keys.parent().unwrap_or(&keys).join("sa2-cache"));
            let sa2 = z0_wallet::sa2_prover::Sa2Config { exe: exe.clone(), suite: self.sa2_suite, keys, manifest_sha3_512: manifest, cache, nice: Some(10), work_dir: None };
            return Some(nice(z0_wallet::stake_prover::StakeProver::sa2(sa2)));
        }
        let p = z0_wallet::stake_prover::StakeProver::new(self.prover.clone()?, self.openvm_toml.clone()?, self.bond_vmexe.clone()?, self.stake_vmexe.clone()?);
        Some(nice(p))
    }
}

/// `stake --amount` (or a resumed queue): plan, queue, prepare exact notes, create the bonds.
#[allow(clippy::too_many_arguments)]
/// Extend the claim keys of the wallet's open-ended bonds (watch list and keystore) when fewer
/// than `OPEN_CLAIM_TOP_UP_EPOCHS` are left past the node's epoch. The caller saves the wallet.
fn top_up_claim_keys(cli: &Cli, w: &mut Wallet, keys: &z0_relation::WalletKeys, rpc: &mut z0_wallet::NodeClient) -> Result<(), WalletError> {
    if !w.staking().bonds.iter().any(|b| b.is_open()) {
        return Ok(());
    }
    let info = stake::staking_info(rpc)?;
    let n = stake::top_up_open_bonds(w, keys, &cli.wallet, info.epoch)?;
    if n > 0 {
        eprintln!("extended the claim keys of {n} open-ended bond(s)");
    }
    Ok(())
}

/// Take in the bonds these keys made from another wallet file (another computer): their claims
/// are found by a rescan, and the next bond never reuses their index.
fn find_bonds_elsewhere(cli: &Cli, w: &mut Wallet, keys: &z0_relation::WalletKeys, rpc: &mut z0_wallet::NodeClient) -> Result<(), WalletError> {
    let added = stake::recover_bonds(w, keys, rpc, &cli.wallet)?;
    if added == 0 {
        return Ok(());
    }
    stake::rebuild_keystore(w, keys, &cli.wallet)?;
    w.scan_mut().reset();
    print_sync(&sync(w, rpc)?);
    receive(w, keys, rpc)?;
    stake::refresh_bonds(w, rpc, &cli.wallet)?;
    w.save(&cli.wallet)?;
    eprintln!("{added} bond(s) made with these keys elsewhere found in the registry");
    Ok(())
}

fn stake_amount(
    cli: &Cli,
    w: &mut Wallet,
    keys: &z0_relation::WalletKeys,
    rpc: &mut z0_wallet::NodeClient,
    prover: &StakeProverOpts,
    pay: &PayProverOpts,
    amount: Option<&str>,
    max_bonds: usize,
    dry_run: bool,
    term: u64,
    fee: u64,
    send_fee: u64,
) -> Result<(), WalletError> {
    let info = stake::staking_info(rpc)?;
    if let Some(a) = amount {
        let amount = parse_amount(a)?;
        let (menu, _) = stake::menu_for(info.open_bonds);
        let plan = stake::plan_stake(amount, &menu, max_bonds)?;
        let classes = |s: &stake::StakeSplit| s.classes().iter().map(|(d, n)| format!("{n} x {}", format_amount(*d))).collect::<Vec<_>>().join(" + ");
        println!("{} in {} bond(s): {}", format_amount(plan.split.staked), plan.split.bonds.len(), classes(&plan.split));
        if plan.split.liquid > 0 {
            println!("{} stays in your balance{}", format_amount(plan.split.liquid), if plan.capped { " (the bond cap dropped the smallest bonds)" } else { "" });
        }
        let first = info.epoch + info.activation_epochs;
        println!("earning from epoch {first} (height {}); about {} per epoch at today's rate", first * info.epoch_blocks, format_amount(plan.split.bonds.iter().map(|d| stake::estimate_epoch_reward(*d, &info, true)).sum()));
        if plan.split.bonds.len() > stake::WARN_BONDS || !plan.alternatives.is_empty() {
            for a in &plan.alternatives {
                let add = if a.add > 0 { format!(" (add {})", format_amount(a.add)) } else { String::new() };
                println!("lighter: {} in {} bond(s){add}: --amount {}", format_amount(a.staked), a.bonds.len(), a.staked / 100_000_000);
            }
        }
        if dry_run {
            println!("dry run: nothing created");
            return Ok(());
        }
        stake::queue_stake(w, &plan.split.bonds);
        w.save(&cli.wallet)?;
    } else if w.staking().stake_queue.is_empty() {
        return Err(WalletError::Format("pass --amount or --denomination (no stake queue to resume)".into()));
    } else {
        println!("resuming the stake queue: {} bond(s) left", w.staking().stake_queue.len());
    }
    let sp = prover.config();
    let pay_cfg = prover_config(&pay.with(prover));
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let path = cli.wallet.clone();
    let made = stake::run_stake_queue(
        w,
        keys,
        rpc,
        &path,
        term,
        fee,
        send_fee,
        stake::BOND_NOTE_INPUTS,
        stake::BOND_NOTE_INPUTS,
        sp.as_ref(),
        &prover.timing(),
        &mut |p| {
            let cfg = pay_cfg.as_ref().map_err(|e| WalletError::Format(format!("{e}")))?;
            let out = prove(cfg, &p.prover_input, &mut |_| {}, &cancel)?;
            Ok((out.proof, out.proof_suite))
        },
        &mut print_stake_progress,
        &mut |m| eprintln!("{m}"),
        &mut |w| w.save(&path),
    )?;
    println!("{} bond(s) submitted; run `z0-wallet staking-daemon` (or turn on auto-attest in the GUI) to attest and claim", made.len());
    Ok(())
}

fn print_stake_progress(p: &z0_wallet::ProveProgress) {
    let s = p.elapsed.as_secs();
    if s > 0 && s % 60 == 0 {
        eprintln!("proving: {} min ({})", s / 60, p.last_line.chars().take(100).collect::<String>());
    }
}

#[derive(Parser)]
#[command(name = "z0-wallet", version, about = "z0 wallet: receive, scan and balance against a z0d node")]
pub(crate) struct Cli {
    /// Wallet file.
    #[arg(long, env = "Z0_WALLET_FILE", default_value = "z0-wallet.json", global = true)]
    pub(crate) wallet: PathBuf,
    /// Environment variable holding the passphrase.
    #[arg(long, default_value = "Z0_WALLET_PASSPHRASE", global = true)]
    passphrase_env: String,
    /// File holding the passphrase (first line; overrides the environment variable).
    #[arg(long, global = true)]
    passphrase_file: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Registry updates, offline (docs/governance.md): make a key, build an update, sign it,
    /// show it. No wallet file and no node needed.
    Governance {
        #[command(subcommand)]
        cmd: GovernanceCmd,
    },
    /// Create a new wallet from a fresh 24-word recovery phrase (printed once).
    Create {
        /// Network name (must match the node's network).
        #[arg(long, default_value = "z0-main")]
        network: String,
        /// Random keys without a recovery phrase (the old behaviour; tests).
        #[arg(long)]
        no_phrase: bool,
        /// First height to scan (the current tip for a brand-new wallet).
        #[arg(long, default_value_t = 0)]
        birthday: u64,
        /// Also write the public backup file here.
        #[arg(long, requires = "recovery_key_out")]
        backup_out: Option<PathBuf>,
        /// Also write the backup's recovery key here (keep it apart from the backup).
        #[arg(long, requires = "backup_out")]
        recovery_key_out: Option<PathBuf>,
        #[command(flatten)]
        form: FormOpts,
        /// The node asked for the network's address form.
        #[command(flatten)]
        node: NodeOpts,
    },
    /// Restore a wallet from its 24-word recovery phrase, or from a backup file and its
    /// recovery key.
    Restore {
        #[arg(long, requires = "recovery_key_file", conflicts_with_all = ["phrase_file", "phrase_env"])]
        backup: Option<PathBuf>,
        #[arg(long, requires = "backup")]
        recovery_key_file: Option<PathBuf>,
        /// File holding the 24 words.
        #[arg(long)]
        phrase_file: Option<PathBuf>,
        /// Environment variable holding the 24 words.
        #[arg(long)]
        phrase_env: Option<String>,
        /// First height to scan (at or below the wallet's first transaction).
        #[arg(long, default_value_t = 0)]
        birthday: u64,
        /// Network name (phrase restores).
        #[arg(long, default_value = "z0-main")]
        network: String,
        /// For a phrase restore: the same form the wallet was created with.
        #[command(flatten)]
        form: FormOpts,
        #[command(flatten)]
        node: NodeOpts,
    },
    /// Export the backup file and its recovery key (needs the passphrase).
    Backup {
        #[arg(long)]
        backup_out: PathBuf,
        #[arg(long)]
        recovery_key_out: PathBuf,
    },
    /// Show the receive address (z0 address and its short fingerprint).
    Address {
        /// Print only the raw hex capability (legacy encoding, for older scripts).
        #[arg(long)]
        hex: bool,
        /// Print a `z0:` payment-request link instead (for a QR code or a "pay" link).
        #[arg(long, conflicts_with = "hex")]
        request: bool,
        /// With --request: amount in Z0.
        #[arg(long, requires = "request")]
        amount: Option<String>,
        /// With --request: who is asking (display only, not sent on chain).
        #[arg(long, requires = "request")]
        label: Option<String>,
        /// With --request: what the payment is for (display only, not sent on chain).
        #[arg(long, requires = "request")]
        message: Option<String>,
        /// The address of this wallet's words on main or test (`main`, `test`), offline: the
        /// network's fixed form, the owner binding from the local pa2-prover. Needs the
        /// passphrase. Prints the full and short address and the capability for genesis.
        #[arg(long, conflicts_with = "request")]
        network: Option<String>,
        /// With --network: the pa2-prover. Default: Z0_PA2_PROVER, beside this program or on PATH.
        #[arg(long, requires = "network")]
        binding_prover: Option<PathBuf>,
        /// Note version 3 networks: the node that says whether the short address is usable
        /// (without one its state is shown as unknown).
        #[command(flatten)]
        node: NodeOpts,
    },
    /// Note version 3 networks: register the short address with proof of work, without coins
    /// (about a minute here; the node checks it). Usable once a block takes it and
    /// it is final.
    RegisterFree {
        #[command(flatten)]
        node: NodeOpts,
    },
    /// Scan the node's best chain for this wallet's notes (the passphrase decrypts the wallet
    /// file; received payments are found by `receive`, which also unseals the keys).
    Sync {
        #[command(flatten)]
        node: NodeOpts,
    },
    /// Write the checked header states that ship with a wallet release (`headers.start`) from
    /// this wallet, synced in light mode with the network's rules. They end 900 blocks below the
    /// tip.
    HeaderStart {
        /// `genesis.json` directory of the network.
        #[arg(long)]
        network_dir: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Sync, then trial-decrypt payment outputs to find payments to this wallet and its change
    /// (unseals the spending keys).
    Receive {
        /// Note version 3 networks: when the short address is not registered and one received
        /// note covers the registry burn and the fee floor, register it now (a payment to this
        /// wallet, proved here; the burn is printed first).
        #[arg(long)]
        auto_register: bool,
        #[command(flatten)]
        prover: ProverOpts,
        #[command(flatten)]
        node: NodeOpts,
    },
    /// Send a private payment: build the witness, prove it (about 20 minutes, 4.3 GB RAM) and
    /// submit it to the node. One input note per payment (plus change).
    Send {
        #[command(flatten)]
        node: NodeOpts,
        #[command(flatten)]
        prover: ProverOpts,
        /// Recipient: an address-book label, a z0 address (z0dev1...), a `z0:` payment-request link,
        /// or a legacy hex receive identity. Several `--to <recipient>:<amount>` pay up to 7
        /// recipients in one payment (one note or two, payment suite 4 keys); no --amount then.
        #[arg(long, required = true)]
        to: Vec<String>,
        /// Amount in Z0 (up to 8 decimals). Optional when the `z0:` link names an amount; if both
        /// are given they must agree.
        #[arg(long)]
        amount: Option<String>,
        /// Fee: a standard tier (zero, low = 0.00001, normal = 0.0001, high = 0.001) or an amount
        /// in Z0. The fee is public: a non-standard amount fingerprints this wallet (a warning is
        /// printed). Carried by the statement; it goes to the block's miner.
        #[arg(long, default_value = "zero")]
        fee: String,
        /// Spend up to N notes (1..=8) when no single note covers amount + fee (payment-air
        /// shapes 1, 2, 3, 4, 6 and 8 -> 2; dev key packages pin only up to 4). The input count is
        /// public; a payment one note covers still spends one. A payment that needs more notes
        /// merges notes first. 1: one note only, never merged.
        #[arg(long, default_value_t = 4)]
        max_inputs: usize,
        /// With --max-inputs 2..=8: when the payment needs more notes than that, do NOT merge
        /// notes first (by default the wallet merges notes to itself in rounds, waits until the
        /// merges are final, then pays).
        #[arg(long)]
        no_consolidate: bool,
        /// Notes per merge (a pinned shape: 4 on dev key packages, 8 on the mainnet package).
        #[arg(long, default_value_t = 8)]
        merge_inputs: usize,
        /// Build and check the witness locally, then stop (no proof, nothing submitted).
        #[arg(long)]
        dry_run: bool,
        /// Note version 3 networks: also register this wallet's address for its short form
        /// (the registry burn is added to the fee). `--to self --amount 0 --register` does
        /// only that.
        #[arg(long)]
        register: bool,
        /// Register with this payment when the address is not registered yet and the funds
        /// cover the registry burn too (docs/short-addresses.md 2.3). The burn is printed
        /// before anything is proved.
        #[arg(long)]
        auto_register: bool,
        /// Accepted for older scripts: registration is never automatic without --auto-register.
        #[arg(long, hide = true)]
        no_auto_register: bool,
    },
    /// Merge small notes into fewer large ones (payments to this wallet): when it holds more than
    /// --many spendable notes, the smallest are merged --merge-inputs at a time.
    Consolidate {
        #[command(flatten)]
        node: NodeOpts,
        #[command(flatten)]
        prover: ProverOpts,
        /// Notes per merge (a pinned shape: 4 on dev key packages, 8 on the mainnet package).
        #[arg(long, default_value_t = 8)]
        merge_inputs: usize,
        /// Merge only while the wallet holds more than this many spendable notes.
        #[arg(long, default_value_t = z0_wallet::consolidate::DEFAULT_MANY_NOTES)]
        many: usize,
        /// Most merges in this run.
        #[arg(long, default_value_t = 4)]
        max_merges: usize,
        /// Keep running: merge again every --every seconds whenever the wallet holds more than
        /// --many spendable notes (received payments stay ready to spend in one payment).
        #[arg(long)]
        auto: bool,
        /// Seconds between the passes of --auto.
        #[arg(long, default_value_t = 600)]
        every: u64,
        /// Show the plan only.
        #[arg(long)]
        dry_run: bool,
    },
    /// Stake. `--amount`: any amount, split into standard bonds (largest first, at most
    /// --max-bonds, the remainder stays liquid); each bond gets a note of exactly its size by a
    /// payment to this wallet, then is created (a resumable queue: run `stake` again without
    /// arguments to resume). `--denomination`: one bond from one note of exactly denomination +
    /// fee. On a chain with open-ended bonds (stake statement v3) there is no term.
    Stake {
        #[command(flatten)]
        node: NodeOpts,
        #[command(flatten)]
        prover: StakeProverOpts,
        #[command(flatten)]
        pay: PayProverOpts,
        /// Any amount in Z0 (minimum: the smallest denomination, 100 Z0 with open-ended bonds).
        #[arg(long, conflicts_with = "denomination")]
        amount: Option<String>,
        /// Most bonds this stake creates (the smallest are dropped first).
        #[arg(long, default_value_t = stake::MAX_BONDS_PER_STAKE)]
        max_bonds: usize,
        /// Show the split, the lighter alternatives and the dates; create nothing.
        #[arg(long)]
        dry_run: bool,
        /// One bond of this denomination in Z0 (100 (v3 only), 1000, 10000 or 100000).
        #[arg(long)]
        denomination: Option<String>,
        /// Fixed-term chains only: term in epochs (1 epoch is about a day): 30, 90, 180 or 360.
        #[arg(long, default_value_t = 30)]
        term: u64,
        /// Fee tier or amount (public; it goes to the miner). The input note must be denomination + fee.
        #[arg(long, default_value = "zero")]
        fee: String,
        /// Fee of each preparing payment to this wallet (`--amount`).
        #[arg(long, default_value = "zero")]
        send_fee: String,
    },
    /// List this wallet's bonds with their status, claims and missed epochs.
    Bonds {
        #[command(flatten)]
        node: NodeOpts,
    },
    /// Unstake. Open-ended bonds (stake statement v3): an unbond request for `--bond N`,
    /// `--all` or `--amount` (whole bonds, smallest first); the bond earns until the end of this
    /// epoch, then waits 7 epochs; `withdraw` then returns the funds. A request cannot be
    /// cancelled. Fixed-term bonds: `--bond N` exits the bond at or after unlock + 7 epochs.
    Unstake {
        #[command(flatten)]
        node: NodeOpts,
        #[command(flatten)]
        prover: StakeProverOpts,
        /// Bond index (from `bonds`).
        #[arg(long, conflicts_with_all = ["all", "amount"])]
        bond: Option<u32>,
        /// Every staked bond.
        #[arg(long, conflicts_with = "amount")]
        all: bool,
        /// At least this many Z0 (whole bonds).
        #[arg(long)]
        amount: Option<String>,
        /// Show the bonds and the date; send nothing.
        #[arg(long)]
        dry_run: bool,
        /// Fixed-term exit fee.
        #[arg(long, default_value = "zero")]
        fee: String,
    },
    /// Exit every bond whose unlock wait is over: the principal (minus the fee) returns as an
    /// ordinary note.
    Withdraw {
        #[command(flatten)]
        node: NodeOpts,
        #[command(flatten)]
        prover: StakeProverOpts,
        #[arg(long, default_value = "zero")]
        fee: String,
    },
    /// After a restore: find this wallet's bonds in the public registry (keys are derived from
    /// the backup) and rebuild the staking keystore; then rescan for claims.
    RecoverBonds {
        #[command(flatten)]
        node: NodeOpts,
    },
    /// Run the staking daemon in the foreground: attest and claim for every active bond in each
    /// epoch's window (Ctrl-C stops). The node must stay online; offline only means no reward
    /// for that epoch. Never run the same staking keys on two machines (that can get the bond
    /// slashed).
    StakingDaemon {
        #[command(flatten)]
        node: NodeOpts,
        #[command(flatten)]
        prover: StakeProverOpts,
        /// Seconds between polls.
        #[arg(long, default_value_t = 10)]
        poll: u64,
        /// Fraction of the attestation window over which the random submission target is drawn.
        #[arg(long, default_value_t = 0.5)]
        window_fraction: f64,
        /// Do one step and exit.
        #[arg(long)]
        once: bool,
    },
    /// Payments submitted by this wallet that are not final yet.
    Pending,
    /// Balance at the last synced tip.
    Balance,
    /// List this wallet's notes.
    Notes,
    #[command(flatten)]
    Extra(extra::Extra),
}

pub(crate) fn passphrase(cli: &Cli) -> Result<Zeroizing<String>, WalletError> {
    let raw = match &cli.passphrase_file {
        Some(p) => Zeroizing::new(std::fs::read_to_string(p)?),
        None => Zeroizing::new(std::env::var(&cli.passphrase_env).map_err(|_| {
            WalletError::Keys(format!("no passphrase: set {} or pass --passphrase-file", cli.passphrase_env))
        })?),
    };
    Ok(Zeroizing::new(raw.lines().next().unwrap_or("").to_string()))
}

pub(crate) fn report_migration(notice: Option<&str>) {
    if let Some(n) = notice {
        eprintln!("z0-wallet: {n}");
    }
}

/// Open (decrypt) the wallet file with the passphrase.
pub(crate) fn open(cli: &Cli) -> Result<Wallet, WalletError> {
    let pass = passphrase(cli)?;
    let w = Wallet::open(&cli.wallet, pass.as_bytes())?;
    report_migration(w.migration_notice());
    Ok(w)
}

fn write_backup(w: &Wallet, pass: &[u8], backup_out: &Path, key_out: &Path) -> Result<(), WalletError> {
    refuse_existing(backup_out)?;
    refuse_existing(key_out)?;
    let (backup, recovery) = w.export_backup(pass)?;
    write_private(backup_out, &backup.to_json())?;
    let key_hex = Zeroizing::new(format!("{}\n", hex::encode(*recovery)));
    write_private(key_out, key_hex.as_bytes())?;
    println!("backup written to {} and recovery key to {}; store them apart", backup_out.display(), key_out.display());
    Ok(())
}

fn role(r: NoteRole) -> &'static str {
    match r {
        NoteRole::Miner => "miner",
        NoteRole::Development => "development",
        NoteRole::Staking => "staking",
        NoteRole::Payment => "payment",
        NoteRole::Founder => "founder",
        NoteRole::LaunchReserve => "launch-reserve",
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

pub(crate) fn print_sync(r: &z0_wallet::SyncReport) {
    println!(
        "synced to height {}: {} blocks scanned, {} new notes, {} blocks rewound",
        r.tip_height, r.scanned_blocks, r.new_notes, r.rewound_blocks
    );
    if r.spent_notes > 0 {
        println!("{} of this wallet's notes were spent", r.spent_notes);
    }
    if r.expired_pending > 0 {
        println!("{} pending payment(s) expired unmined; their notes are spendable again", r.expired_pending);
    }
    if r.completed_pending > 0 {
        println!("{} payment(s) are now final", r.completed_pending);
    }
    if r.verified {
        println!("headers, proof of work and blocks were checked by this wallet");
    }
    for w in &r.warnings {
        println!("warning: {w}");
    }
    if r.forged_ignored > 0 {
        println!("warning: ignored {} reward openings for this wallet that did not match their commitments", r.forged_ignored);
    }
}

/// The long address, and on a note version 3 wallet the short one with its state (`None`
/// inside: the node did not say).
pub(crate) fn print_addresses(w: &Wallet, short: Option<Option<z0_wallet::ShortState>>) {
    use z0_wallet::ShortState as S;
    let address = w.address();
    println!("address ({} characters, compare the fingerprint with the recipient):", address.len());
    println!("{address}");
    let (Some(text), Some(state)) = (w.short_address(0), short) else { return };
    let note = match state {
        Some(S::Usable) => "usable",
        Some(S::Confirming) => "registered, usable once final",
        Some(S::NotRegistered) => "not usable yet, it needs a registration",
        Some(S::Unsupported) => "this network has no address registry",
        None => "usable once registered, the node did not say",
    };
    println!("short address ({} characters, {note}):", text.len());
    println!("{text}");
}

/// Prove the payment `req` of `w` with one input and submit it. Returns the payment id.
#[allow(clippy::too_many_arguments)]
fn prove_and_submit(
    cli: &Cli,
    w: &mut Wallet,
    keys: &z0_relation::WalletKeys,
    rpc: &mut z0_wallet::NodeClient,
    cfg: &ProverConfig,
    slot: &z0_wallet::prover_slot::ProverSlot,
    req: &SendRequest,
    opts: &z0_wallet::SendOptions,
) -> Result<String, WalletError> {
    if cfg.pa2.is_some() {
        check_suite(cfg, rpc)?;
    }
    let guard = slot.acquire(&mut || eprintln!("another proof holds the prover slot: waiting for it"))?;
    let prepared = z0_wallet::prepare_send_with(w, keys, rpc, req, 1, opts);
    w.save(&cli.wallet)?;
    let prepared = prepared?;
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let out = prove(cfg, &prepared.prover_input, &mut |_| {}, &cancel)?;
    drop(guard);
    let outcome = z0_wallet::submit_and_record(w, rpc, &prepared, &out.proof, out.proof_suite, now_unix())?;
    w.save(&cli.wallet)?;
    Ok(outcome.submitted().id[..16].to_string())
}

/// The `--to <recipient>:<amount>` list of a payment to several recipients, or `None` for one
/// `--to` in the plain form (with --amount, or a `z0:` link).
fn destinations(to: &[String], amount: Option<&str>) -> Result<Option<Vec<(String, u64)>>, WalletError> {
    let split = |t: &str| -> Option<(String, u64)> {
        let (who, a) = t.rsplit_once(':')?;
        Some((who.trim().to_string(), parse_amount(a).ok()?)).filter(|(w, _)| !w.is_empty())
    };
    if to.len() == 1 && (amount.is_some() || z0_wallet::uri::is_uri(&to[0]) || split(&to[0]).is_none()) {
        return Ok(None);
    }
    if amount.is_some() {
        return Err(WalletError::Format("with several --to, each names its amount (--to <recipient>:<amount>) and --amount is not used".into()));
    }
    if to.len() > z0_wallet::MAX_RECIPIENTS {
        return Err(WalletError::Format(format!("one payment pays at most {} recipients", z0_wallet::MAX_RECIPIENTS)));
    }
    to.iter().map(|t| split(t).ok_or_else(|| WalletError::Format(format!("--to {t}: expected <recipient>:<amount>")))).collect::<Result<Vec<_>, _>>().map(Some)
}

/// `send` with several `--to <recipient>:<amount>`: one payment, one output per recipient.
fn send_many(cli: &Cli, node: &NodeOpts, prover: &ProverOpts, destinations: &[(String, u64)], fee: u64, max_inputs: usize, dry_run: bool) -> Result<(), WalletError> {
    let cfg = if dry_run { None } else { Some(prover_config(prover)?) };
    let shapes = match &cfg {
        Some(c) => c.shapes(),
        None => prover_config(prover).map(|c| c.shapes()).unwrap_or_else(|_| ProverConfig::default().shapes()),
    };
    if !is_standard_fee(fee) {
        eprintln!("warning: fee {} is not a standard tier; the fee is public and an unusual value fingerprints this wallet", format_amount(fee));
    }
    let pass = passphrase(cli)?;
    let (mut w, keys) = Wallet::open_with_keys(&cli.wallet, pass.as_bytes())?;
    drop(pass);
    report_migration(w.migration_notice());
    let book = AddressBook::load_or_new(&cli.wallet, &w)?;
    let mut rpc = node.connect()?;
    let mut payees = Vec::with_capacity(destinations.len());
    for (to, amount) in destinations {
        let (recipient, label, tag) = if to.eq_ignore_ascii_case("self") {
            (w.capability().to_vec(), "self".to_string(), [0u8; 4])
        } else {
            z0_wallet::resolve_address(&mut rpc, &book, w.chain_id(), to)?
        };
        payees.push(z0_wallet::Payee { recipient, label, amount: *amount, tag });
    }
    z0_wallet::node::attach_owner_binder(&mut w, &mut rpc, prover.pa2_prover.as_deref())?;
    print_sync(&sync(&mut w, &mut rpc)?);
    receive(&mut w, &keys, &mut rpc)?;
    w.save(&cli.wallet)?;
    if let Some(cfg) = cfg.as_ref().filter(|c| c.pa2.is_some()) {
        check_suite(cfg, &mut rpc)?;
    }
    let slot = z0_wallet::prover_slot::ProverSlot { path: prover.prover_slot.clone() };
    let guard = slot.acquire(&mut || eprintln!("another proof holds the prover slot: waiting for it"))?;
    let prepared = z0_wallet::prepare_send_many(&w, &keys, &mut rpc, &payees, fee, max_inputs, &shapes);
    drop(keys);
    w.save(&cli.wallet)?;
    let prepared = prepared?;
    println!(
        "payment to {} recipients: {} + fee {}, change {}; {} input(s), {} outputs; reference height {}, anchor height {}",
        payees.len(),
        format_amount(prepared.total()),
        format_amount(prepared.fee),
        format_amount(prepared.change),
        prepared.inputs.len(),
        prepared.outputs.len(),
        prepared.reference_height,
        prepared.anchor_height
    );
    println!("  {} to {}", format_amount(prepared.amount), prepared.to);
    for o in &prepared.more {
        println!("  {} to {}", format_amount(o.amount), o.to);
    }
    let Some(cfg) = cfg else {
        println!("dry run: not proving, nothing submitted");
        return Ok(());
    };
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let out = prove(&cfg, &prepared.prover_input, &mut |_| {}, &cancel)?;
    drop(guard);
    println!("proof: {} bytes in {:.0} s", out.proof.len(), out.elapsed.as_secs_f64());
    let outcome = z0_wallet::submit_and_record(&mut w, &mut rpc, &prepared, &out.proof, out.proof_suite, now_unix())?;
    w.save(&cli.wallet)?;
    let submitted = outcome.submitted();
    match outcome.unconfirmed() {
        None => println!("submitted payment {}; it can be mined until height {} (the inputs are locked until then)", &submitted.id[..16], submitted.valid_until_height),
        Some(why) => println!(
            "payment {} was sent and the node did not confirm it ({why}); it may still be mined. The inputs stay locked until height {}: do not send this payment again before then",
            &submitted.id[..16],
            submitted.valid_until_height
        ),
    }
    Ok(())
}

/// Input and merge counts within what the prover's memory proves in one step
/// ([`ProverConfig::several_inputs`]); larger payments go through merges of smaller shapes.
fn inputs_for_memory(cfg: Option<&ProverConfig>, max_inputs: usize, merge_inputs: usize) -> (usize, usize) {
    let Some(cfg) = cfg else { return (max_inputs, merge_inputs) };
    let (pay, merge) = (cfg.several_inputs(max_inputs), cfg.several_inputs(merge_inputs));
    if pay < max_inputs || merge < merge_inputs {
        eprintln!("the prover's memory proves payments of up to {} input(s) at a time: larger ones are made in steps", pay.max(merge));
    }
    (pay, merge)
}

/// What `consolidate` merges with.
struct Tidy<'a> {
    cfg: Option<&'a ProverConfig>,
    slot: &'a z0_wallet::prover_slot::ProverSlot,
    many: usize,
    merge_inputs: usize,
    max_merges: usize,
}

/// One pass of `consolidate`: sync, then up to `max_merges` merges of the smallest spendable
/// notes while the wallet holds more than `many`. The exact note of any bond size and notes
/// worth less than their share of a merge's fee floor are left alone.
fn consolidate_once(cli: &Cli, w: &mut Wallet, keys: &z0_relation::WalletKeys, rpc: &mut z0_wallet::NodeClient, t: &Tidy<'_>) -> Result<(), WalletError> {
    print_sync(&sync(w, rpc)?);
    receive(w, keys, rpc)?;
    w.save(&cli.wallet)?;
    let bonds: Vec<u64> = stake::menu_for(true).0.iter().map(|d| d.saturating_add(stake::DEFAULT_STAKE_FEE)).collect();
    let dust = 3 * z0_wallet::FEE_FLOOR.1;
    let groups = z0_wallet::consolidate::plan_tidy_skipping(w.scan(), t.many, t.merge_inputs, t.max_merges, &|n| n.amount <= dust || bonds.contains(&n.amount));
    if groups.is_empty() {
        println!("nothing to merge (at most {} spendable notes, or merges are pending)", t.many);
        return Ok(());
    }
    for (i, g) in groups.iter().enumerate() {
        println!("merge {}: {} notes, {}", i + 1, g.len(), format_amount(g.iter().map(|n| n.amount).sum()));
    }
    let Some(cfg) = t.cfg else {
        println!("dry run: nothing proven or submitted");
        return Ok(());
    };
    if cfg.pa2.is_some() {
        check_suite(cfg, rpc)?;
    }
    if let Some(warn) = cfg.memory_warning(t.merge_inputs) {
        eprintln!("warning: {warn}");
    }
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let ids = z0_wallet::consolidate::run_merges(
        w,
        keys,
        rpc,
        &groups,
        0,
        t.slot,
        &mut |p| {
            let out = prove(cfg, &p.prover_input, &mut |_| {}, &cancel).map_err(|e| cfg.explain_failure(e, p.inputs.len()))?;
            Ok((out.proof, out.proof_suite))
        },
        &mut |m| eprintln!("{m}"),
    );
    w.save(&cli.wallet)?;
    let ids = ids?;
    println!("submitted {} merge(s): {}", ids.len(), ids.iter().map(|i| &i[..16.min(i.len())]).collect::<Vec<_>>().join(", "));
    Ok(())
}

fn prover_config(p: &ProverOpts) -> Result<ProverConfig, WalletError> {
    if let Some(exe) = &p.pa2_prover {
        let keys = p.pa2_keys.clone().ok_or_else(|| WalletError::Format("--pa2-prover needs --pa2-keys (or Z0_PA2_KEYS)".into()))?;
        let manifest = p.pa2_manifest.clone().ok_or_else(|| WalletError::Format("--pa2-prover needs --pa2-manifest (or Z0_PA2_MANIFEST)".into()))?;
        let cache = p.pa2_cache.clone().unwrap_or_else(|| keys.parent().unwrap_or(&keys).join("pa2-cache"));
        let mut c = ProverConfig::pa2(Pa2Config { exe: exe.clone(), suite: p.pa2_suite, kind: p.pa2_kind.clone(), keys, manifest_sha3_512: manifest, cache });
        c.memory_limit = p.prover_memory_gib.map(|g| (g * (1u64 << 30) as f64) as u64);
        if p.no_nice {
            c.nice = None;
        }
        c.check()?;
        return Ok(c);
    }
    let need = |o: &Option<PathBuf>, what: &str, env: &str| {
        o.clone().ok_or_else(|| WalletError::Format(format!("the prover is not configured: pass --{what} or set {env}")))
    };
    let mut c = ProverConfig::new(need(&p.prover, "prover", "Z0_PROVER")?, need(&p.openvm_toml, "openvm-toml", "Z0_OPENVM_TOML")?, need(&p.vmexe, "vmexe", "Z0_VMEXE")?);
    if p.no_nice {
        c.nice = None;
    }
    c.check()?;
    Ok(c)
}

#[derive(Subcommand)]
enum GovernanceCmd {
    /// Make a governance key: writes its secret seed (keep it offline) and prints the public key.
    Keygen {
        #[arg(long)]
        seed_out: PathBuf,
    },
    /// Build an unsigned update and write it (hex) to `--out`.
    New {
        #[arg(long)]
        sequence: u64,
        /// Activation height (a cancel: the height of the block that will include it).
        #[arg(long)]
        activation: u64,
        /// set_treasury, add_chain, disable_entry, enable_entry, rotate_keys or cancel.
        #[arg(long)]
        action: String,
        /// set_treasury: sha256d, quantus or anchor.
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        chain: Option<u8>,
        /// set_treasury: the script (Quantus: the rewards preimage) as hex.
        #[arg(long)]
        script: Option<String>,
        /// add_chain: a chain spec file (JSON, the `anchoring.chains` format).
        #[arg(long)]
        spec: Option<PathBuf>,
        /// rotate_keys: a new public key (hex); repeat for each.
        #[arg(long = "key")]
        keys: Vec<String>,
        #[arg(long)]
        threshold: Option<u8>,
        /// cancel: the sequence of the update to cancel.
        #[arg(long)]
        cancel: Option<u64>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Add one signature to an update file (in place).
    Sign {
        #[arg(long)]
        update: PathBuf,
        /// The seed file of this key (`governance keygen`).
        #[arg(long, required_unless_present = "dev_key")]
        seed_file: Option<PathBuf>,
        /// Dev networks: deterministic dev key 0, 1 or 2 (NOT secret).
        #[arg(long, conflicts_with = "seed_file")]
        dev_key: Option<u8>,
        /// This key's index in the key set (the order of the genesis `governance.keys`).
        #[arg(long)]
        index: u8,
        /// `getinfo` chain_id.
        #[arg(long)]
        chain_id: String,
        /// `getinfo` validation_tag.
        #[arg(long)]
        validation_tag: String,
        #[arg(long, default_value_t = 1)]
        protocol_version: u32,
    },
    /// Print an update file as JSON.
    Show {
        #[arg(long)]
        update: PathBuf,
    },
}

fn governance_cmd(cmd: &GovernanceCmd) -> Result<(), WalletError> {
    use z0_wallet::governance as g;
    let bad = WalletError::Format;
    match cmd {
        GovernanceCmd::Keygen { seed_out } => {
            refuse_existing(seed_out)?;
            let (seed, public) = g::new_key().map_err(WalletError::Keys)?;
            write_private(seed_out, seed.as_bytes())?;
            println!("public_key {public}");
            println!("fingerprint {}", g::fingerprint(&public).map_err(bad)?);
        }
        GovernanceCmd::New { sequence, activation, action, target, chain, script, spec, keys, threshold, cancel, out } => {
            refuse_existing(out)?;
            let spec = spec.as_ref().map(std::fs::read).transpose()?;
            let u = g::build(&g::UpdateSpec {
                sequence: *sequence,
                activation_height: *activation,
                action: action.clone(),
                target: target.clone(),
                chain: *chain,
                script: script.clone(),
                spec,
                keys: keys.clone(),
                threshold: *threshold,
                cancel: *cancel,
            })
            .map_err(bad)?;
            std::fs::write(out, g::to_text(&u))?;
            println!("{}", g::show(&u));
        }
        GovernanceCmd::Sign { update, seed_file, dev_key, index, chain_id, validation_tag, protocol_version } => {
            let mut u = g::parse(&std::fs::read_to_string(update)?).map_err(bad)?;
            let key = match (seed_file, dev_key) {
                (Some(f), _) => g::key_from_seed_hex(&Zeroizing::new(std::fs::read_to_string(f)?)).map_err(WalletError::Keys)?,
                (None, Some(i)) => z0_ledger::governance::dev_key(*i),
                (None, None) => return Err(bad("--seed-file or --dev-key".into())),
            };
            let ctx = g::context(chain_id, *protocol_version, validation_tag).map_err(bad)?;
            g::sign(&mut u, &key, *index, &ctx).map_err(WalletError::Keys)?;
            std::fs::write(update, g::to_text(&u))?;
            println!("{}", g::show(&u));
        }
        GovernanceCmd::Show { update } => {
            let u = g::parse(&std::fs::read_to_string(update)?).map_err(bad)?;
            println!("{}", g::show(&u));
        }
    }
    Ok(())
}

fn run(cli: &Cli) -> Result<(), WalletError> {
    match &cli.command {
        Command::Governance { cmd } => governance_cmd(cmd)?,
        Command::Create { network, no_phrase, birthday, backup_out, recovery_key_out, form, node } => {
            refuse_existing(&cli.wallet)?;
            let pass = passphrase(cli)?;
            let w = if *no_phrase {
                let keys = z0_relation::WalletKeys::generate().map_err(|e| WalletError::Keys(format!("{e:?}")))?;
                let mut w = form.with(network, node, |f| Wallet::from_keys_as(&keys, network, pass.as_bytes(), KdfParams::default(), f))?;
                w.scan_mut().birthday = *birthday;
                w.save_new(&cli.wallet)?;
                println!("created {} on {} (no recovery phrase)", cli.wallet.display(), w.network());
                println!("fingerprint: {}", w.fingerprint());
                print_addresses(&w, Some(Some(z0_wallet::ShortState::NotRegistered)));
                w
            } else {
                extra::create_with_phrase(cli, network, *birthday, form, node)?
            };
            if let (Some(b), Some(k)) = (backup_out, recovery_key_out) {
                write_backup(&w, pass.as_bytes(), b, k)?;
            } else {
                println!("no backup written yet: run `z0-wallet backup` and store the result offline");
            }
        }
        Command::Restore { backup, recovery_key_file, phrase_file, phrase_env, birthday, network, form, node } => {
            let (Some(backup), Some(recovery_key_file)) = (backup, recovery_key_file) else {
                return extra::restore_from_phrase(cli, network, phrase_file, phrase_env, *birthday, form, node);
            };
            refuse_existing(&cli.wallet)?;
            let pass = passphrase(cli)?;
            let b = BackupFile::from_json(&std::fs::read(backup)?)?;
            let text = Zeroizing::new(std::fs::read_to_string(recovery_key_file)?);
            let mut key = Zeroizing::new([0u8; 32]);
            hex::decode_to_slice(text.trim(), key.as_mut_slice()).map_err(|_| WalletError::Format("recovery key: expected 64 hex characters".into()))?;
            let w = Wallet::restore(&b, key, pass.as_bytes(), KdfParams::default())?;
            w.save_new(&cli.wallet)?;
            println!("restored {} on {}; fingerprint {}", cli.wallet.display(), w.network(), w.fingerprint());
            println!("run `z0-wallet sync` to find its notes");
        }
        Command::Backup { backup_out, recovery_key_out } => {
            let pass = passphrase(cli)?;
            let w = Wallet::open(&cli.wallet, pass.as_bytes())?;
            report_migration(w.migration_notice());
            write_backup(&w, pass.as_bytes(), backup_out, recovery_key_out)?;
        }
        Command::Address { hex, network: Some(network), binding_prover, .. } => {
            let pass = passphrase(cli)?;
            let w = Wallet::open(&cli.wallet, pass.as_bytes())?;
            let keys = w.unlock(pass.as_bytes())?;
            let exe = binding_prover.clone().or_else(z0_wallet::prover::find_pa2_prover).ok_or_else(|| {
                WalletError::Format("the owner binding comes from the payment prover and no pa2-prover was found: give --binding-prover or set Z0_PA2_PROVER".into())
            })?;
            let kind = z0_wallet::node::MAIN_PAYMENT_KIND;
            let a = w.address_on(&keys, network, &|pk: &[u8]| z0_wallet::prover::owner_binding(&exe, kind, pk))?;
            if *hex {
                println!("{}", hex::encode(&a.capability));
            } else {
                println!("network:     {} (offline, {})", a.network, z0_wallet::AddressForm::main());
                println!("fingerprint: {}", z0_wallet::fingerprint(&a.capability));
                println!("address ({} characters):\n{}", a.address.len(), a.address);
                println!("short address ({} characters, usable once registered):\n{}", a.short.len(), a.short);
                println!("capability ({} bytes, hex):\n{}", a.capability.len(), hex::encode(&a.capability));
            }
        }
        Command::RegisterFree { node } => {
            let w = open(cli)?;
            if w.short_address(0).is_none() {
                return Err(WalletError::Format("this wallet has no short address (note version 3 networks only)".into()));
            }
            let mut rpc = node.connect()?;
            let cancel = std::sync::atomic::AtomicBool::new(false);
            let mut report = |n: u64, expected: u64| {
                if n % 100 == 0 {
                    eprintln!("working: {n} tries (about {expected} expected)");
                }
            };
            match z0_wallet::free_register_checked(&w.chain_id(), w.capability(), &w.scan().headers, &mut rpc, &cancel, &mut report)? {
                Some(id) => println!("submitted {id}: the short address is usable once the registration is final"),
                None => println!("nothing to do: the short address is registered already, or the network takes no free registration now"),
            }
        }
        Command::Address { hex, request, amount, label, message, node, .. } => {
            let w = open(cli)?;
            if *request {
                let req = z0_wallet::uri::PaymentRequest {
                    address: w.address(),
                    amount: amount.as_deref().map(parse_amount).transpose()?,
                    label: label.clone(),
                    message: message.clone(),
                };
                let uri = z0_wallet::uri::format(&req);
                // Parse it back, so a label or message the format refuses fails here, not at the payer.
                z0_wallet::uri::parse(&uri)?;
                println!("fingerprint: {}", w.fingerprint());
                println!("{uri}");
            } else if *hex {
                println!("{}", w.capability_hex());
            } else {
                println!("network:     {}", w.network());
                println!("fingerprint: {}", w.fingerprint());
                let state = match w.short_address(0) {
                    None => None,
                    Some(_) => Some(node.connect().and_then(|mut rpc| z0_wallet::short_address_state(&w, &mut rpc)).ok()),
                };
                print_addresses(&w, state);
            }
        }
        Command::Sync { node } => {
            let mut w = open(cli)?;
            let mut rpc = node.connect()?;
            let r = sync(&mut w, &mut rpc)?;
            w.save(&cli.wallet)?;
            print_sync(&r);
            if !w.scan().undecrypted.is_empty() {
                println!("{} block(s) with payments not checked for incoming payments yet: run `z0-wallet receive`", w.scan().undecrypted.len());
            }
        }
        Command::HeaderStart { network_dir, out } => {
            let w = open(cli)?;
            let rules = z0_wallet::headers::LightRules::load(network_dir)?;
            let chain = z0_wallet::headers::HeaderChain::restore(rules, &w.scan().headers)
                .ok_or_else(|| WalletError::Refused("this wallet has not checked the header chain: sync it with public nodes and the network directory first".into()))?;
            let height = chain.tip().height.saturating_sub(z0_wallet::headers::START_DEPTH);
            let text = chain.start_text(height).ok_or_else(|| WalletError::Refused("too few checked headers are kept".into()))?;
            std::fs::write(out, text)?;
            println!("header states up to height {height} written to {}", out.display());
        }
        Command::Receive { node, prover, auto_register } => {
            let pass = passphrase(cli)?;
            let (mut w, keys) = match Wallet::open_with_keys(&cli.wallet, pass.as_bytes()) {
                Err(WalletError::Keys(m)) if m.contains("watch-only") => return extra::receive_watch_only(cli, node),
                other => other?,
            };
            report_migration(w.migration_notice());
            let mut rpc = node.connect()?;
            z0_wallet::node::attach_owner_binder(&mut w, &mut rpc, prover.pa2_prover.as_deref())?;
            print_sync(&sync(&mut w, &mut rpc)?);
            let r = receive(&mut w, &keys, &mut rpc)?;
            w.save(&cli.wallet)?;
            println!(
                "checked {} block(s) with payments: {} new payment note(s), {} received; {} note(s) found spent",
                r.blocks,
                r.new_notes,
                format_amount(r.received),
                r.spent_found
            );
            if *auto_register {
                if let Some((req, opts, burn)) = z0_wallet::auto_register_when_funded(&w, &mut rpc)? {
                    println!("registering the short address with the funds received: registry burn {} and the fee floor", format_amount(burn));
                    let cfg = prover_config(prover)?;
                    let slot = z0_wallet::prover_slot::ProverSlot { path: prover.prover_slot.clone() };
                    let id = prove_and_submit(cli, &mut w, &keys, &mut rpc, &cfg, &slot, &req, &opts)?;
                    println!("registration {id} sent, the short address is usable once it is final");
                }
            }
        }
        Command::Send { node, prover, to, amount, fee, max_inputs, no_consolidate, merge_inputs, dry_run, register, auto_register, no_auto_register } => {
            if let Some(destinations) = destinations(to, amount.as_deref())? {
                if *register || *auto_register {
                    return Err(WalletError::Format("a payment to several recipients carries no registration".into()).into());
                }
                return send_many(cli, node, prover, &destinations, parse_fee(fee)?, *max_inputs, *dry_run);
            }
            let to = &to[0];
            let cfg = if *dry_run { None } else { Some(prover_config(prover)?) };
            let (max_inputs, merge_inputs) = &inputs_for_memory(cfg.as_ref(), *max_inputs, *merge_inputs);
            let pass = passphrase(cli)?;
            let (mut w, keys) = Wallet::open_with_keys(&cli.wallet, pass.as_bytes())?;
            drop(pass);
            report_migration(w.migration_notice());
            let book = AddressBook::load_or_new(&cli.wallet, &w)?;
            // `--to self`: this wallet's own address (e.g. to make an exact note for a bond).
            let request = if z0_wallet::uri::is_uri(to) { Some(z0_wallet::uri::parse(to)?) } else { None };
            let mut tag = [0u8; 4];
            let (recipient, label) = if to.trim().eq_ignore_ascii_case("self") {
                (w.capability().to_vec(), "self".to_string())
            } else if let Some(r) = &request {
                let (cap, _) = resolve_recipient(&book, w.chain_id(), &r.address)?;
                (cap, r.label.clone().unwrap_or_else(|| z0_address::short_form(&r.address)))
            } else {
                // A short address is looked up in the node's registry (and checked against it).
                let mut lookup = node.connect()?;
                let (cap, label, t) = z0_wallet::resolve_address(&mut lookup, &book, w.chain_id(), to)?;
                tag = t;
                (cap, label)
            };
            let mut options = z0_wallet::SendOptions { tag, register: *register, others: vec![] };
            let amount = match (amount.as_deref().map(parse_amount).transpose()?, request.as_ref().and_then(|r| r.amount)) {
                (Some(a), Some(b)) if a != b => {
                    return Err(WalletError::Format(format!("--amount {} differs from the link's amount {}", format_amount(a), format_amount(b))).into())
                }
                (Some(a), _) | (None, Some(a)) => a,
                (None, None) => return Err(WalletError::Format("no amount: pass --amount (the link names none)".into()).into()),
            };
            if let Some(r) = &request {
                println!("payment request from {}", r.label.as_deref().unwrap_or("(no label)"));
                if let Some(m) = &r.message {
                    println!("message: {m}");
                }
                println!("to {} for {}", z0_address::short_form(&r.address), format_amount(amount));
            }
            let req = SendRequest { recipient, label, amount, fee: parse_fee(fee)? };
            if !is_standard_fee(req.fee) {
                let tiers: Vec<String> = FEE_TIERS.iter().map(|(n, a)| format!("{n} = {}", format_amount(*a))).collect();
                eprintln!(
                    "warning: fee {} is not a standard tier ({}); the fee is public and an unusual value fingerprints this wallet",
                    format_amount(req.fee),
                    tiers.join(", ")
                );
            }
            let mut rpc = node.connect()?;
            z0_wallet::node::attach_owner_binder(&mut w, &mut rpc, prover.pa2_prover.as_deref())?;
            print_sync(&sync(&mut w, &mut rpc)?);
            receive(&mut w, &keys, &mut rpc)?;
            w.save(&cli.wallet)?;
            // The registry burn of a registration comes on top of the fee: print it first.
            let mut burn = 0;
            if *register {
                burn = z0_wallet::registry_burn(&w, &z0_wallet::node::node_info(&mut rpc)?)?.unwrap_or(0);
            } else if *auto_register && !*no_auto_register {
                if let Some(b) = z0_wallet::auto_register(&w, &mut rpc, &req)? {
                    (options.register, burn) = (true, b);
                }
            }
            if options.register {
                println!("this payment also registers this wallet's short address: registry burn {} on top of the fee", format_amount(burn));
            }
            let slot = z0_wallet::prover_slot::ProverSlot { path: prover.prover_slot.clone() };
            // With the fee floor of the largest payment allowed, so merges leave room for it.
            let floor = z0_wallet::fee_floor(&w, &z0_wallet::node::node_info(&mut rpc)?, *max_inputs)?;
            let need = req.amount.saturating_add(req.fee).saturating_add(burn).saturating_add(floor);
            if let Some(why) = cfg.as_ref().and_then(ProverConfig::merge_blocked).filter(|_| *max_inputs < 2) {
                if let Some(e) = z0_wallet::consolidate::several_notes_blocked(w.scan(), need, &why) {
                    return Err(e.into());
                }
            }
            let merge_first = !*dry_run
                && !*no_consolidate
                && *max_inputs > 1
                && z0_wallet::consolidate::plan_for_payment(w.scan(), need, *max_inputs, *merge_inputs).is_ok_and(|p| !p.groups.is_empty());
            if let (true, Some(cfg)) = (merge_first, cfg.as_ref()) {
                if cfg.pa2.is_some() {
                    check_suite(cfg, &mut rpc)?;
                }
                if let Some(warn) = cfg.memory_warning(*merge_inputs) {
                    eprintln!("warning: merging small notes first; {warn}");
                }
                let cancel = std::sync::atomic::AtomicBool::new(false);
                let wallet_path = cli.wallet.clone();
                let made = z0_wallet::consolidate::consolidate_for_payment(
                    &mut w,
                    &keys,
                    &mut rpc,
                    need,
                    *max_inputs,
                    *merge_inputs,
                    0,
                    &slot,
                    &mut |p| {
                        let out = prove(cfg, &p.prover_input, &mut |_| {}, &cancel).map_err(|e| cfg.explain_failure(e, p.inputs.len()))?;
                        Ok((out.proof, out.proof_suite))
                    },
                    &mut |m| eprintln!("{m}"),
                    &mut |w| w.save(&wallet_path),
                    15,
                    3 * 3600,
                )?;
                println!("{made} merge(s) final: the payment now fits in {max_inputs} input(s)");
            }
            // The prover slot before the witness: waiting for another proof never ages it.
            let guard = slot.acquire(&mut || eprintln!("another proof holds the prover slot: waiting for it"))?;
            let prepared = z0_wallet::prepare_send_with(&w, &keys, &mut rpc, &req, *max_inputs, &options);
            drop(keys);
            // The set asked of a public node is kept for the next attempt, failed or not.
            w.save(&cli.wallet)?;
            let prepared = prepared?;
            println!(
                "payment to {}: {} + fee {}, change {}; reference height {}, anchor height {}, {} output(s)",
                prepared.to,
                format_amount(prepared.amount),
                format_amount(prepared.fee),
                format_amount(prepared.change),
                prepared.reference_height,
                prepared.anchor_height,
                prepared.outputs.len()
            );
            println!("witness checked locally against the node's context (the pinned relation accepts it)");
            let Some(cfg) = cfg else {
                println!("dry run: not proving, nothing submitted");
                return Ok(());
            };
            if cfg.pa2.is_some() {
                check_suite(&cfg, &mut rpc)?;
                println!("proving with pa2-prover for payment suite {} (keys match the node's pinned manifest; Ctrl-C cancels; the private input is removed)", cfg.proof_suite());
            } else {
                println!("proving: this takes about 20 minutes and 4.3 GB of RAM (Ctrl-C cancels; the private input is removed)");
            }
            let cancel = std::sync::atomic::AtomicBool::new(false);
            let mut last = 0u64;
            let out = prove(&cfg, &prepared.prover_input, &mut |p| {
                let s = p.elapsed.as_secs();
                if s >= last + 30 {
                    last = s;
                    eprintln!("  proving... {}m{:02}s (~{:.0}%)", s / 60, s % 60, p.estimate * 100.0);
                }
            }, &cancel)
            .map_err(|e| cfg.explain_failure(e, prepared.inputs.len()))?;
            drop(guard);
            println!("proof: {} bytes in {:.0} s", out.proof.len(), out.elapsed.as_secs_f64());
            let outcome = z0_wallet::submit_and_record(&mut w, &mut rpc, &prepared, &out.proof, out.proof_suite, now_unix())?;
            w.save(&cli.wallet)?;
            let submitted = outcome.submitted();
            match outcome.unconfirmed() {
                None => println!(
                    "submitted payment {}; it can be mined until height {} (the input is locked until then)",
                    &submitted.id[..16],
                    submitted.valid_until_height
                ),
                Some(why) => println!(
                    "payment {} was sent and the node did not confirm it ({why}); it may still be mined. The input stays locked until height {}: do not send this payment again before then",
                    &submitted.id[..16],
                    submitted.valid_until_height
                ),
            }
        }
        Command::Consolidate { node, prover, merge_inputs, many, max_merges, auto, every, dry_run } => {
            let cfg = if *dry_run { None } else { Some(prover_config(prover)?) };
            let merge_inputs = inputs_for_memory(cfg.as_ref(), 1, *merge_inputs).1;
            let pass = passphrase(cli)?;
            let (mut w, keys) = Wallet::open_with_keys(&cli.wallet, pass.as_bytes())?;
            drop(pass);
            let mut rpc = node.connect()?;
            z0_wallet::node::attach_owner_binder(&mut w, &mut rpc, prover.pa2_prover.as_deref())?;
            let slot = z0_wallet::prover_slot::ProverSlot { path: prover.prover_slot.clone() };
            let tidy = Tidy { cfg: cfg.as_ref(), slot: &slot, many: *many, merge_inputs, max_merges: *max_merges };
            if !*auto || *dry_run {
                consolidate_once(cli, &mut w, &keys, &mut rpc, &tidy)?;
                return Ok(());
            }
            println!("merging small notes whenever the wallet holds more than {many}, checking every {every} s (Ctrl-C stops)");
            loop {
                if let Err(e) = consolidate_once(cli, &mut w, &keys, &mut rpc, &tidy) {
                    eprintln!("consolidate: {e}");
                }
                std::thread::sleep(std::time::Duration::from_secs((*every).max(10)));
            }
        }
        Command::Stake { node, prover, pay, amount, max_bonds, dry_run, denomination, term, fee, send_fee } => {
            eprintln!("note: {PROOF_NOTICE}");
            let pass = passphrase(cli)?;
            let (mut w, keys) = Wallet::open_with_keys(&cli.wallet, pass.as_bytes())?;
            drop(pass);
            let fee = parse_fee(fee)?;
            let mut rpc = node.connect()?;
            z0_wallet::node::attach_owner_binder(&mut w, &mut rpc, pay.pa2_prover.as_deref())?;
            print_sync(&sync(&mut w, &mut rpc)?);
            receive(&mut w, &keys, &mut rpc)?;
            stake::refresh_bonds(&mut w, &mut rpc, &cli.wallet)?;
            find_bonds_elsewhere(cli, &mut w, &keys, &mut rpc)?;
            top_up_claim_keys(cli, &mut w, &keys, &mut rpc)?;
            w.save(&cli.wallet)?;
            let Some(denomination) = denomination else {
                return stake_amount(cli, &mut w, &keys, &mut rpc, prover, pay, amount.as_deref(), *max_bonds, *dry_run, *term, fee, parse_fee(send_fee)?);
            };
            let d = parse_amount(denomination)?;
            let sp = prover.config();
            let created =
                stake::create_bond_timed(&mut w, &keys, &mut rpc, &cli.wallet, d, *term, fee, sp.as_ref(), &prover.timing(), &mut print_stake_progress, &mut |m| eprintln!("{m}"))?;
            w.save(&cli.wallet)?;
            let eb = stake::staking_info(&mut rpc).map(|i| i.epoch_blocks).unwrap_or(1440);
            if created.unlock_epoch == u64::MAX {
                println!(
                    "bond #{} submitted ({}): {}, open-ended; created in epoch {}, attests from epoch {} (height {}) until you unstake it",
                    created.index,
                    &created.id[..16.min(created.id.len())],
                    format_amount(d),
                    created.creation_epoch,
                    created.activation_epoch,
                    created.activation_epoch * eb + z0_ledger::stake::ATTESTATION_START_OFFSET
                );
                println!("run `z0-wallet staking-daemon` (or turn on auto-attest in the GUI) to attest and claim automatically");
                return Ok(());
            }
            println!(
                "bond #{} submitted ({}): {} for {} epochs; created in epoch {}, attests epochs {}..{} (from height {}), exit from epoch {}",
                created.index,
                &created.id[..16.min(created.id.len())],
                format_amount(d),
                term,
                created.creation_epoch,
                created.activation_epoch,
                created.unlock_epoch - 1,
                created.activation_epoch * eb + z0_ledger::stake::ATTESTATION_START_OFFSET,
                created.unlock_epoch + 7
            );
            println!("run `z0-wallet staking-daemon` (or turn on auto-attest in the GUI) to attest and claim automatically");
        }
        Command::Bonds { node } => {
            let mut w = open(cli)?;
            let mut rpc = node.connect()?;
            sync(&mut w, &mut rpc)?;
            stake::refresh_bonds(&mut w, &mut rpc, &cli.wallet)?;
            w.save(&cli.wallet)?;
            let info = stake::staking_info(&mut rpc)?;
            println!("note: {PROOF_NOTICE}");
            if info.dev_native {
                println!("note: {DEV_NATIVE_NOTICE}");
            }
            println!(
                "height {} epoch {}; window {}..{} {}; eligible weight {}",
                info.height,
                info.epoch,
                info.window_first,
                info.window_last,
                if info.context.is_some() { "(open)" } else { "(not open yet)" },
                format_amount(info.eligible_weight)
            );
            let views = stake::bond_views(&w, &info);
            if views.is_empty() {
                println!("no bonds");
            }
            for v in views.iter().filter(|v| v.open) {
                let state = if v.unstake_requested {
                    "unstake requested".to_string()
                } else if let Some(h) = v.exit_height {
                    format!("{} (exit from epoch {}, height {h})", v.status.label(), v.exit_epoch)
                } else {
                    v.status.label().to_string()
                };
                println!(
                    "#{:<3} {:>12} open  from epoch {}  {:<44} claims {} ({})  missed {}  ~{}/epoch",
                    v.index,
                    format_amount(v.denomination),
                    v.activation_epoch,
                    state,
                    v.claims,
                    format_amount(v.claimed),
                    v.missed,
                    format_amount(v.estimate_per_epoch)
                );
            }
            for v in views.into_iter().filter(|v| !v.open) {
                println!(
                    "#{:<3} {:>12} term {:>3}  epochs {}..{}  exit from {}  {:<18} claims {} ({})  missed {}  ~{}/epoch",
                    v.index,
                    format_amount(v.denomination),
                    v.term_epochs,
                    v.activation_epoch,
                    v.unlock_epoch - 1,
                    v.exit_epoch,
                    v.status.label(),
                    v.claims,
                    format_amount(v.claimed),
                    v.missed,
                    format_amount(v.estimate_per_epoch)
                );
            }
        }
        Command::Unstake { node, prover, bond, all, amount, dry_run, fee } => {
            let pass = passphrase(cli)?;
            let (mut w, keys) = Wallet::open_with_keys(&cli.wallet, pass.as_bytes())?;
            drop(pass);
            let mut rpc = node.connect()?;
            z0_wallet::node::attach_owner_binder(&mut w, &mut rpc, None)?;
            sync(&mut w, &mut rpc)?;
            stake::refresh_bonds(&mut w, &mut rpc, &cli.wallet)?;
            let info = stake::staking_info(&mut rpc)?;
            let sp = prover.config();
            if !info.open_bonds {
                let bond = bond.ok_or_else(|| WalletError::Format("fixed-term bonds exit one at a time: pass --bond N".into()))?;
                let id = stake::exit_bond_timed(&mut w, &keys, &mut rpc, bond, parse_fee(fee)?, sp.as_ref(), &prover.timing(), &mut print_stake_progress, &mut |m| eprintln!("{m}"))?;
                w.save(&cli.wallet)?;
                println!("exit of bond #{bond} submitted ({}); the principal returns as an ordinary note once mined and final", &id[..16.min(id.len())]);
                return Ok(());
            }
            let target = match (bond, all, amount) {
                (Some(i), _, _) => stake::UnstakeTarget::Bond(*i),
                (None, true, _) => stake::UnstakeTarget::All,
                (None, false, Some(a)) => stake::UnstakeTarget::Amount(parse_amount(a)?),
                _ => return Err(WalletError::Format("pass --bond N, --all or --amount".into())),
            };
            let picked = stake::unstake_selection(&w, target)?;
            let total: u64 = picked.iter().filter_map(|i| w.staking().bond(*i)).map(|b| b.denomination).sum();
            let exit_epoch = info.epoch + 1 + info.unlock_lag_epochs;
            println!(
                "unstake {} in {} bond(s) ({}); they earn until the end of epoch {}, funds back from epoch {exit_epoch} (block {}); this cannot be cancelled",
                format_amount(total),
                picked.len(),
                picked.iter().map(|i| format!("#{i}")).collect::<Vec<_>>().join(", "),
                info.epoch,
                exit_epoch * info.epoch_blocks
            );
            if *dry_run {
                println!("dry run: nothing proven or submitted");
                return Ok(());
            }
            let done = stake::request_unstake(&mut w, &keys, &mut rpc, &cli.wallet, target, sp.as_ref(), &prover.timing(), &mut print_stake_progress, &mut |m| eprintln!("{m}"));
            w.save(&cli.wallet)?;
            for r in done? {
                println!("bond #{}: unstake request submitted ({}) for epoch {}; withdraw from epoch {} (block {})", r.index, &r.id[..16.min(r.id.len())], r.request_epoch, r.exit_epoch, r.exit_height);
            }
        }
        Command::Withdraw { node, prover, fee } => {
            let pass = passphrase(cli)?;
            let (mut w, keys) = Wallet::open_with_keys(&cli.wallet, pass.as_bytes())?;
            drop(pass);
            let mut rpc = node.connect()?;
            z0_wallet::node::attach_owner_binder(&mut w, &mut rpc, None)?;
            sync(&mut w, &mut rpc)?;
            stake::refresh_bonds(&mut w, &mut rpc, &cli.wallet)?;
            let info = stake::staking_info(&mut rpc)?;
            let ready = stake::exitable_bonds(&w, info.epoch);
            if ready.is_empty() {
                println!("no bond is ready to withdraw");
            }
            let sp = prover.config();
            for i in ready {
                let id = stake::exit_bond_timed(&mut w, &keys, &mut rpc, i, parse_fee(fee)?, sp.as_ref(), &prover.timing(), &mut print_stake_progress, &mut |m| eprintln!("{m}"));
                w.save(&cli.wallet)?;
                println!("bond #{i}: exit submitted ({}); the principal returns as an ordinary note once mined and final", id.map(|id| id[..16.min(id.len())].to_string())?);
            }
        }
        Command::RecoverBonds { node } => {
            let pass = passphrase(cli)?;
            let (mut w, keys) = Wallet::open_with_keys(&cli.wallet, pass.as_bytes())?;
            drop(pass);
            let mut rpc = node.connect()?;
            z0_wallet::node::attach_owner_binder(&mut w, &mut rpc, None)?;
            let added = stake::recover_bonds(&mut w, &keys, &mut rpc, &cli.wallet)?;
            stake::rebuild_keystore(&mut w, &keys, &cli.wallet)?;
            w.scan_mut().rescan();
            print_sync(&sync(&mut w, &mut rpc)?);
            stake::refresh_bonds(&mut w, &mut rpc, &cli.wallet)?;
            w.save(&cli.wallet)?;
            println!("{added} bond(s) recovered; {} in this wallet", w.staking().bonds.len());
            for i in stake::reused_indices(&w, &keys, &mut rpc)? {
                println!("bond #{i}: two bonds were made on this index; they share one vote per epoch and one end tag, and only one of them can be withdrawn");
            }
        }
        Command::StakingDaemon { node, prover, poll, window_fraction, once } => {
            println!("note: {PROOF_NOTICE}");
            println!("staking daemon: keep this node online; offline only means no reward for that epoch.");
            println!("NEVER run the same staking keys on two machines: two signers can sign different checkpoints and get the bond removed from staking.");
            let pass = passphrase(cli)?;
            // Unlock once: only the keystore key K_s stays in memory (hot keys: attest, not spend).
            let (mut w, keys) = Wallet::open_with_keys(&cli.wallet, pass.as_bytes())?;
            drop(pass);
            let mut rpc = node.connect()?;
            // Open-ended bonds: extend their claim keys while the spending keys are unlocked
            // (the daemon itself holds no key that derives more).
            z0_wallet::node::attach_owner_binder(&mut w, &mut rpc, None)?;
            stake::refresh_bonds(&mut w, &mut rpc, &cli.wallet)?;
            find_bonds_elsewhere(cli, &mut w, &keys, &mut rpc)?;
            top_up_claim_keys(cli, &mut w, &keys, &mut rpc)?;
            drop(keys);
            // The daemon follows a public node only as far as the headers checked here.
            if !node.public_nodes.is_empty() {
                print_sync(&sync(&mut w, &mut rpc)?);
            }
            let key = stake::keystore_key(&mut w)?;
            w.staking_mut().auto_attest = true;
            w.save(&cli.wallet)?;
            let chain = w.chain_id();
            let held = stake::HeldBonds::of(&w);
            let checked_height = w.scan().cursor().map(|c| c.height);
            drop(w);
            let cfg = DaemonConfig { window_fraction: *window_fraction, poll: std::time::Duration::from_secs((*poll).max(1)), checked_height, ..Default::default() };
            let (mut daemon, start) = StakingDaemon::start(&cli.wallet, key, chain, &mut rpc, cfg)?;
            daemon.set_prover(prover.config());
            daemon.set_held_bonds(Some(held));
            println!("{}{}", start.note, start.barrier.map(|b| format!("; restore barrier: epoch {b}")).unwrap_or_default());
            let stop = std::sync::atomic::AtomicBool::new(false);
            let print = |r: &Result<z0_wallet::stake_daemon::StepReport, WalletError>| match r {
                Ok(s) => {
                    for (b, e, c) in &s.submitted {
                        println!("height {}: attested bond #{b} for epoch {e} (claim {})", s.height, format_amount(*c));
                    }
                    for m in &s.messages {
                        println!("height {}: {m}", s.height);
                    }
                }
                Err(e) => eprintln!("staking daemon: {e}"),
            };
            if *once {
                let r = daemon.step(&mut rpc);
                print(&r);
                r?;
            } else {
                daemon.run(&mut rpc, &stop, print);
            }
        }
        Command::Pending => {
            let w = open(cli)?;
            let tip = w.balance().tip;
            if w.scan().pending.is_empty() {
                println!("no pending payments");
            }
            for p in &w.scan().pending {
                let status = match p.mined_height {
                    Some(h) => format!("mined at {h}, {} confirmations, not final yet (finalized height {})", tip.saturating_sub(h) + 1, w.scan().finalized),
                    None if tip >= p.valid_until_height => "expired (released at next sync)".to_string(),
                    None => format!("in mempool, valid until {}", p.valid_until_height),
                };
                println!(
                    "{}  to {}  {} + fee {} (change {})  ref {}  {}",
                    &p.id[..16],
                    p.to,
                    format_amount(p.amount),
                    format_amount(p.fee),
                    format_amount(p.change),
                    p.reference_height,
                    status
                );
            }
        }
        Command::Balance => {
            let w = open(cli)?;
            let b = w.balance();
            println!("tip height:  {}", b.tip);
            println!("total:       {}", format_amount(b.total));
            println!("mature:      {}", format_amount(b.mature));
            println!("immature:    {}  (rewards mature after {} blocks)", format_amount(b.immature), w.reward_maturity());
            if b.confirming > 0 {
                println!("confirming:  {}  (payments and change, spendable at block {})", format_amount(b.confirming), b.confirming_at);
            }
            println!("spendable:   {}", format_amount(b.spendable));
            println!("pending out: {}", format_amount(b.pending_out));
            println!("  miner:       {}", format_amount(b.miner));
            println!("  development: {}", format_amount(b.development));
            println!("  staking:     {}", format_amount(b.staking));
            if b.founder > 0 || b.launch_reserve > 0 {
                println!("  founder:     {}", format_amount(b.founder));
                println!("  launch reserve: {}", format_amount(b.launch_reserve));
            }
            println!("  received:    {}", format_amount(b.received));
        }
        Command::Notes => {
            let w = open(cli)?;
            let s = w.scan();
            println!("{:>10}  {:>3}  {:<11}  {:>22}  {:<9}  commitment", "height", "idx", "role", "amount", "status");
            for n in &s.notes {
                let status = match n.spent_height {
                    Some(_) => "spent",
                    None if s.is_pending(n) => "pending",
                    None if s.is_spendable(n) => "spendable",
                    None if n.is_reward() => "immature",
                    None => "confirming",
                };
                println!("{:>10}  {:>3}  {:<11}  {:>22}  {:<9}  {}", n.height, n.index, role(n.role), format_amount(n.amount), status, &n.commitment[..32]);
            }
            println!("{} notes", s.notes.len());
        }
        Command::Extra(e) => extra::run(cli, e)?,
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("z0-wallet: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::destinations;

    #[test]
    fn several_recipients_each_name_their_amount() {
        let to = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(destinations(&to(&["z0abc"]), Some("1")).unwrap(), None);
        assert_eq!(destinations(&to(&["z0abc"]), None).unwrap(), None, "one plain recipient keeps --amount");
        assert_eq!(destinations(&to(&["z0abc:1.5"]), None).unwrap(), Some(vec![("z0abc".into(), 150_000_000)]));
        assert_eq!(destinations(&to(&["z0abc:1", "z0def:0.25"]), None).unwrap(), Some(vec![("z0abc".into(), 100_000_000), ("z0def".into(), 25_000_000)]));
        assert!(destinations(&to(&["z0abc:1", "z0def:2"]), Some("3")).is_err());
        assert!(destinations(&to(&["z0abc:1", "z0def"]), None).is_err());
        assert!(destinations(&to(&["z0abc:1", ":2"]), None).is_err());
        assert!(destinations(&vec!["z0abc:1".to_string(); 8], None).is_err());
    }
}
