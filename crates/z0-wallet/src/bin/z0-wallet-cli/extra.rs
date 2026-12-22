//! `z0-wallet` commands for the recovery phrase, subaddresses, payment proofs, view keys,
//! watch-only wallets and reward accounts (kept apart from the main command file).

use std::path::{Path, PathBuf};

use clap::Subcommand;
use zeroize::Zeroizing;

use z0_wallet::store::{refuse_existing, write_private};
use z0_wallet::rewards::{self, RewardAccountState};
use z0_wallet::viewkey::{ViewKey, ViewLevel};
use z0_wallet::voter::{pairing_path, KeyAnswer, Pairing, PairingCode, PairingFile, VoterSetup, MAX_BONDS_PER_REQUEST};
use z0_wallet::NodeRpc;
use z0_wallet::{format_amount, payproof, receive::receive_watch, sync, transfers, KdfParams, Wallet, WalletError};

use super::{open, passphrase, print_addresses, report_migration, Cli, FormOpts, NodeOpts};

#[derive(Subcommand)]
pub enum Extra {
    /// Pair with a z0-voter (its code, or @file for its pairing file). The voter then holds
    /// the weekly voting keys and the staking daemon registers them each week.
    VoterPair { code: String },
    /// Make a new voter key and pair with it: `out` is the setup file for the voter
    /// (`z0-voter import`, or `z0d --voter-setup`). This wallet keeps only the pairing.
    VoterSetup {
        /// host:port at which this wallet reaches the voter.
        #[arg(long)]
        address: String,
        out: PathBuf,
    },
    /// Forget the paired voter: the staking daemon registers its own weekly keys again.
    VoterUnpair,
    /// Write a key request for the paired voter (when the daemon cannot reach it); answer it
    /// with `z0-voter answer` and take the answer with `voter-import`.
    VoterRequest {
        #[command(flatten)]
        node: NodeOpts,
        out: PathBuf,
    },
    /// Take the voter's answer to the last `voter-request`.
    VoterImport { answer: PathBuf },
    /// Show the 24-word recovery phrase again (needs the passphrase; wallets made before
    /// phrases existed, or with --no-phrase, have none).
    ShowPhrase,
    /// Derive a new subaddress (one per customer or per payer). Needs the passphrase to unseal
    /// the keys, or a watch-only wallet with a full view key.
    NewAddress {
        /// Label kept in the wallet file (customer id, purpose).
        #[arg(long, default_value = "")]
        label: String,
    },
    /// List the primary address and all subaddresses with their balances.
    Addresses {
        /// Print the full addresses instead of their short form.
        #[arg(long)]
        full: bool,
    },
    /// Incoming and outgoing transfers per address.
    Transfers {
        #[arg(long)]
        min_height: Option<u64>,
        /// Only incoming.
        #[arg(long = "in", conflicts_with = "outgoing")]
        incoming: bool,
        /// Only outgoing.
        #[arg(long = "out")]
        outgoing: bool,
    },
    /// Make a payment proof (z0pay1...) for a received note (by commitment) or a sent payment
    /// (by payment id or recipient output commitment).
    ProvePayment {
        #[command(flatten)]
        node: NodeOpts,
        /// Note commitment or payment id (hex).
        what: String,
    },
    /// Verify a payment proof against the node (does not need a wallet file).
    VerifyPayment {
        #[command(flatten)]
        node: NodeOpts,
        /// The proof string, or @file to read it from a file.
        proof: String,
        /// Also require that it pays this address.
        #[arg(long)]
        address: Option<String>,
    },
    /// Export a view key file: incoming-only (default) or full (also sees spends and can
    /// derive subaddresses). It cannot spend, but it is secret: store it like a backup.
    ExportViewKey {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        full: bool,
    },
    /// Create a watch-only wallet file (--wallet) from a view key file.
    CreateWatch {
        #[arg(long)]
        view_key: PathBuf,
        /// First height to scan.
        #[arg(long, default_value_t = 0)]
        birthday: u64,
    },
    /// The reward account of this wallet's address: mining credits not claimed yet.
    Rewards {
        #[command(flatten)]
        node: NodeOpts,
    },
    /// Ask the node to claim the reward account: every mature credit as one note to this
    /// wallet, in the next block built from that node's templates.
    ClaimRewards {
        #[command(flatten)]
        node: NodeOpts,
    },
}

fn key_err(e: WalletError) -> WalletError {
    e
}

/// `create`: a wallet from a fresh recovery phrase, shown once.
pub fn create_with_phrase(cli: &Cli, network: &str, birthday: u64, form: &FormOpts, node: &NodeOpts) -> Result<Wallet, WalletError> {
    let pass = passphrase(cli)?;
    let (mut w, phrase) = form.with(network, node, |f| Wallet::create_with_phrase_as(network, pass.as_bytes(), KdfParams::default(), f))?;
    w.scan_mut().birthday = birthday;
    w.save_new(&cli.wallet)?;
    println!("created {} on {}", cli.wallet.display(), w.network());
    println!("fingerprint: {}", w.fingerprint());
    println!("note version: {}", if w.is_tagged() { 3 } else { 2 });
    print_addresses(&w, Some(Some(z0_wallet::ShortState::NotRegistered)));
    println!();
    println!("RECOVERY PHRASE (24 words). Write it down on paper, in order, and keep it offline.");
    println!("Anyone who has these words can spend this wallet. They are shown only now");
    println!("(later: `z0-wallet show-phrase`, which needs the passphrase).");
    println!();
    for (i, word) in phrase.split(' ').enumerate() {
        print!("{:>2}. {:<10}", i + 1, word);
        if i % 6 == 5 {
            println!();
        }
    }
    println!();
    Ok(w)
}

fn read_phrase(file: &Option<PathBuf>, env: &Option<String>) -> Result<Zeroizing<String>, WalletError> {
    match (file, env) {
        (Some(f), _) => Ok(Zeroizing::new(std::fs::read_to_string(f)?)),
        (None, Some(v)) => std::env::var(v).map(Zeroizing::new).map_err(|_| WalletError::Keys(format!("environment variable {v} is not set"))),
        (None, None) => Err(WalletError::Format("give --phrase-file or --phrase-env, or --backup with --recovery-key-file".into())),
    }
}

/// `restore --phrase-file F | --phrase-env V [--birthday H]`.
pub fn restore_from_phrase(cli: &Cli, network: &str, file: &Option<PathBuf>, env: &Option<String>, birthday: u64, form: &FormOpts, node: &NodeOpts) -> Result<(), WalletError> {
    refuse_existing(&cli.wallet)?;
    let phrase = read_phrase(file, env)?;
    let pass = passphrase(cli)?;
    let w = form.with(network, node, |f| Wallet::restore_from_phrase_as(network, &phrase, pass.as_bytes(), KdfParams::default(), birthday, f))?;
    w.save_new(&cli.wallet)?;
    println!("restored {} on {}; fingerprint {}", cli.wallet.display(), w.network(), w.fingerprint());
    println!("note version: {}", if w.is_tagged() { 3 } else { 2 });
    println!("scanning starts at height {birthday}: run `z0-wallet receive` to find its notes");
    Ok(())
}

/// `receive` for a watch-only wallet.
pub fn receive_watch_only(cli: &Cli, node: &NodeOpts) -> Result<(), WalletError> {
    let mut w = open(cli)?;
    let mut rpc = node.connect()?;
    super::print_sync(&sync(&mut w, &mut rpc)?);
    let r = receive_watch(&mut w, &mut rpc)?;
    w.save(&cli.wallet)?;
    println!("watch-only: {} new payment note(s), {} received", r.new_notes, format_amount(r.received));
    Ok(())
}

/// Open the wallet with its keys, as a payment does, and return it with its keystore key, which
/// authenticates the voter pairing (made and saved on first use).
fn pairing_key(cli: &Cli) -> Result<(Wallet, Zeroizing<[u8; 32]>), WalletError> {
    let pass = passphrase(cli)?;
    let (mut w, keys) = Wallet::open_with_keys(&cli.wallet, pass.as_bytes())?;
    drop((pass, keys));
    let new_key = z0_wallet::stake::stored_keystore_key(&w)?.is_none();
    let key = z0_wallet::stake::keystore_key(&mut w)?;
    if new_key {
        w.save(&cli.wallet)?;
    }
    Ok((w, key))
}

fn paired(cli: &Cli, key: &[u8; 32]) -> Result<Pairing, WalletError> {
    Pairing::load(&cli.wallet, key)?.ok_or_else(|| WalletError::Refused("no voter paired (voter-pair)".into()))
}

fn read_arg_or_file(s: &str) -> Result<String, WalletError> {
    match s.strip_prefix('@') {
        Some(path) => Ok(std::fs::read_to_string(Path::new(path))?),
        None => Ok(s.to_string()),
    }
}

pub fn run(cli: &Cli, cmd: &Extra) -> Result<(), WalletError> {
    match cmd {
        Extra::VoterPair { code } => {
            let code = match code.strip_prefix('@') {
                Some(f) => serde_json::from_slice::<PairingFile>(&std::fs::read(f)?).map_err(|e| WalletError::Format(format!("pairing file: {e}")))?.code()?,
                None => PairingCode::parse(code)?,
            };
            let (_, key) = pairing_key(cli)?;
            Pairing::new(&code).save(&cli.wallet, &key)?;
            println!("paired with the voter at {}; the staking daemon registers its keys from the next week", code.address);
            if code.secret.is_none() {
                println!("this code carries no pairing secret: the voter answers it only by file (voter-request); take the code from an updated voter to pair over the network");
            }
        }
        Extra::VoterSetup { address, out } => {
            refuse_existing(out)?;
            let (w, key) = pairing_key(cli)?;
            let (setup, pairing) = VoterSetup::create(&w.chain_id(), address)?;
            setup.write(out)?;
            drop(setup);
            pairing.save(&cli.wallet, &key)?;
            println!("voter setup written to {}; move it to the voter and run `z0-voter import` there (or start z0d with --voter-setup). Paired with the voter at {address}", out.display());
        }
        Extra::VoterUnpair => {
            pairing_key(cli)?;
            match std::fs::remove_file(pairing_path(&cli.wallet)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => println!("no voter paired; weekly keys registered from the next week are this wallet's own"),
            }
        }
        Extra::VoterRequest { node, out } => {
            let (w, key) = pairing_key(cli)?;
            let mut p = paired(cli, &key)?;
            let chain = w.chain_id();
            let mut rpc = node.connect()?;
            let fin = rpc.call("getfinality", serde_json::json!({}))?;
            let week = fin["weekly"]["registration"]["week"].as_u64().ok_or_else(|| WalletError::Refused("the node has no weekly key registration open".into()))?;
            let ks = z0_wallet::stake::read_keystore(&cli.wallet, &key, &chain)?;
            let mut bonds = vec![];
            for b in ks.bonds.iter().filter(|b| p.key(week, b.index).is_none()) {
                let k: [u8; 32] = hex::decode(&b.stake_secret).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| WalletError::Format("keystore stake secret".into()))?;
                bonds.push((b.index, k));
            }
            if bonds.is_empty() {
                println!("every bond has its key for week {week}");
                return Ok(());
            }
            let more = bonds.len() > MAX_BONDS_PER_REQUEST;
            bonds.truncate(MAX_BONDS_PER_REQUEST);
            let req = p.request_file(&chain, week, &bonds)?;
            std::fs::write(out, serde_json::to_vec_pretty(&req).expect("request serializes"))?;
            p.save(&cli.wallet, &key)?;
            println!("request for week {week}, {} bond(s){}", bonds.len(), if more { "; import the answer, then request again for the rest" } else { "" });
        }
        Extra::VoterImport { answer } => {
            let a: KeyAnswer = serde_json::from_slice(&std::fs::read(answer)?).map_err(|e| WalletError::Format(format!("answer: {e}")))?;
            let (w, key) = pairing_key(cli)?;
            let mut p = paired(cli, &key)?;
            let n = p.import(&w.chain_id(), &a)?;
            p.save(&cli.wallet, &key)?;
            println!("{n} key(s) taken");
        }
        Extra::ShowPhrase => {
            let pass = passphrase(cli)?;
            let w = Wallet::open(&cli.wallet, pass.as_bytes())?;
            report_migration(w.migration_notice());
            match w.recovery_phrase(pass.as_bytes())? {
                Some(p) => {
                    eprintln!("Recovery phrase: anyone who sees these words can spend this wallet.");
                    for (i, word) in p.split(' ').enumerate() {
                        println!("{:>2}. {word}", i + 1);
                    }
                }
                None => println!(
                    "this wallet has no recovery phrase (made before phrases, or with --no-phrase); its keys are random and cannot be shown as words: keep its `backup` files instead"
                ),
            }
        }
        Extra::NewAddress { label } => {
            let pass = passphrase(cli)?;
            let mut w = Wallet::open(&cli.wallet, pass.as_bytes())?;
            let keys = if w.is_watch_only() { None } else { Some(w.unlock(pass.as_bytes())?) };
            drop(pass);
            let e = w.new_address(keys.as_ref(), label).map_err(key_err)?;
            w.save(&cli.wallet)?;
            let a = w.address_of(e.index).expect("just added");
            println!("subaddress {} {}", e.index, if e.label.is_empty() { String::new() } else { format!("({})", e.label) });
            if w.is_tagged() {
                println!("a short address: it can be paid once this wallet's address is registered (`send --to self --amount 0 --register`)");
            }
            println!("fingerprint: {}", z0_wallet::address::short_form(&a));
            println!("{a}");
        }
        Extra::Addresses { full } => {
            let w = open(cli)?;
            let s = w.scan();
            let mut bal = std::collections::BTreeMap::<u32, u64>::new();
            for n in s.notes.iter().filter(|n| n.spent_height.is_none()) {
                *bal.entry(s.address_index(&n.commitment)).or_default() += n.amount;
            }
            let show = |i: u32, label: &str| {
                let a = w.address_of(i).unwrap_or_default();
                let shown = if *full { a.clone() } else { z0_wallet::address::short_form(&a) };
                println!("{:>6}  {:>22}  {:<20}  {shown}", i, format_amount(bal.get(&i).copied().unwrap_or(0)), label);
            };
            println!("{:>6}  {:>22}  {:<20}  address", "index", "balance", "label");
            show(0, "primary");
            for a in w.addresses() {
                show(a.index, &a.label);
            }
        }
        Extra::Transfers { min_height, incoming, outgoing } => {
            let w = open(cli)?;
            let (i, o) = match (incoming, outgoing) {
                (true, false) => (true, false),
                (false, true) => (false, true),
                _ => (true, true),
            };
            for t in transfers::list(&w, i, o, min_height.unwrap_or(0)) {
                println!(
                    "{:<3} {:>10} {:>22}  sub {:<4} {:>5} conf {:<9} {}",
                    if t.direction == transfers::Direction::In { "in" } else { "out" },
                    t.height.map_or("pending".to_string(), |h| h.to_string()),
                    format_amount(t.amount),
                    t.address_index,
                    t.confirmations,
                    if t.is_final { "final" } else { "not final" },
                    &t.commitment[..16.min(t.commitment.len())]
                );
            }
        }
        Extra::ProvePayment { node, what } => {
            let w = open(cli)?;
            // Also accept a unique prefix (16+ hex) of a payment id or commitment, as `send` and
            // `transfers` print them.
            let what = &{
                let p = what.to_ascii_lowercase();
                let s = w.scan();
                let mut all: Vec<&String> = s.notes.iter().map(|n| &n.commitment).chain(s.sent.iter().flat_map(|x| [&x.id, &x.commitment])).filter(|c| c.starts_with(&p)).collect();
                all.sort();
                all.dedup();
                match all.as_slice() {
                    [one] if p.len() >= 16 => (*one).clone(),
                    [_, _, ..] => return Err(WalletError::Format(format!("{p} matches several payments or notes; give more characters"))),
                    _ => p,
                }
            };
            let proof = if w.scan().notes.iter().any(|n| n.commitment == what.to_ascii_lowercase()) {
                payproof::prove_received(&w, what)?
            } else {
                let mut rpc = node.connect()?;
                payproof::prove_sent(&w, &mut rpc, what)?
            };
            println!("{proof}");
        }
        Extra::VerifyPayment { node, proof, address } => {
            let text = read_arg_or_file(proof)?;
            let mut rpc = node.connect()?;
            let v = payproof::verify(&mut rpc, &text, address.as_deref())?;
            println!("valid payment proof");
            println!("amount:        {}", format_amount(v.amount));
            println!("to:            {}", z0_wallet::address::short_form(&v.address));
            println!("block:         {} ({})", v.height, &v.block_id[..16.min(v.block_id.len())]);
            println!("confirmations: {}", v.confirmations);
            println!("final:         {}", if v.is_final { "yes" } else { "no" });
            println!("commitment:    {}", v.commitment);
            println!("memo:          none (z0 notes carry no memo)");
        }
        Extra::ExportViewKey { out, full } => {
            refuse_existing(out)?;
            let level = if *full { ViewLevel::Full } else { ViewLevel::Incoming };
            let pass = passphrase(cli)?;
            let w = Wallet::open(&cli.wallet, pass.as_bytes())?;
            let vk = if w.is_watch_only() {
                ViewKey::from_watch_wallet(&w, level)?
            } else {
                ViewKey::from_wallet(&w, &w.unlock(pass.as_bytes())?, level)?
            };
            write_private(out, &vk.to_json())?;
            println!("{} view key written to {} (cannot spend; keep it secret)", if *full { "full" } else { "incoming-only" }, out.display());
        }
        Extra::CreateWatch { view_key, birthday } => {
            refuse_existing(&cli.wallet)?;
            let vk = ViewKey::from_json(&Zeroizing::new(std::fs::read(view_key)?))?;
            let pass = passphrase(cli)?;
            let w = Wallet::create_watch_only(&vk, pass.as_bytes(), KdfParams::default(), *birthday)?;
            w.save_new(&cli.wallet)?;
            println!("watch-only wallet {} on {}; fingerprint {}", cli.wallet.display(), w.network(), w.fingerprint());
        }
        Extra::Rewards { node } => {
            let w = open(cli)?;
            let mut rpc = node.connect()?;
            match rewards::reward_account(&w, &mut rpc)? {
                RewardAccountState::Unsupported => println!("this network has no reward accounts for this wallet"),
                RewardAccountState::Unregistered => println!("no reward account: this wallet's address is not registered (`send --to self --amount 0 --register`)"),
                RewardAccountState::Account(a) => {
                    println!("reward account: {}, claimable now {}", format_amount(a.total), format_amount(a.claimable));
                    for (height, atoms) in &a.credits {
                        println!("  credit at {height:>10}  {:>22}  claimable from {}", format_amount(*atoms), height.saturating_add(a.maturity_blocks));
                    }
                }
            }
        }
        Extra::ClaimRewards { node } => {
            let w = open(cli)?;
            let mut rpc = node.connect()?;
            match rewards::claim_rewards(&w, &mut rpc)? {
                0 => println!("claim requested; nothing is mature yet, the node claims as credits mature"),
                n => println!("claim requested: {} as one note to this wallet in the next block built from this node's templates", format_amount(n)),
            }
            println!("the request stays on this node only: it must mine, or serve the templates of a miner");
        }
    }
    Ok(())
}
