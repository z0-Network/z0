//! z0 wallet core.
//!
//! Shared by the CLI (`z0-wallet`) and the GUI. The wallet is node-backed: it reads the chain
//! from a z0d node over RPC and never validates consensus itself.
//!
//! * [`store`]: the wallet file (version 2). Everything but a minimal header (version,
//!   network, Argon2id parameters and salt, nonce) is AES-256-GCM encrypted under a data key
//!   derived from the passphrase; the spending keys are additionally sealed under a separate
//!   wrap key that is re-derived from the passphrase for each send. Opening the file (sync,
//!   balance, notes, address) therefore needs the passphrase. Written atomically with a fresh
//!   nonce and mode 0600 on unix; version 1 files are migrated on open.
//! * [`scan`]: finds this wallet's reward notes in block reward openings, checks each opening
//!   recomputes to its published commitment, sees our notes spent in payment statements, tracks
//!   pending sends, tracks block ids and rewinds on reorgs.
//! * [`address`]: the z0 address format (Bech32m over an F4Jumbled capability, `z0dev1...`).
//! * [`address_book`]: labelled receive identities of others, in `<wallet>.contacts.json`,
//!   encrypted under the wallet's data key.
//! * [`node`]: the node RPC (`getinfo`, `getblocks`) over blocking HTTP(S), and `sync`.
//! * [`light`]: light mode: public nodes (no token, https, failover over a list) instead of an
//!   own node, and spend witnesses hidden among decoys.
//! * [`headers`]: light mode's own header chain: linkage, proof of work, difficulty and time
//!   rules checked with the node's functions, and every scanned block held to its header.
//! * [`send`]: builds a payment (input selection, outputs, the node's spend witness, signature,
//!   local relation check) and submits the proven payment.
//! * [`prover`]: runs the external payment provers.
//! * [`receive`]: trial decryption of payment outputs (needs the keys) and nullifier learning.
//!
//! See `docs/wallet.md`.

#![forbid(unsafe_code)]

pub mod address;
pub mod address_book;
mod file_lock;
pub mod headers;
pub mod journal;
pub mod light;
pub mod mnemonic;
pub mod node;
pub mod note_split;
pub mod payproof;
pub mod prover;
pub mod prover_slot;
pub mod receive;
pub mod recovery;
pub mod rewards;
pub mod sa2_prover;
pub mod scan;
pub mod consolidate;
pub mod free_register;
pub mod governance;
pub mod send;
pub mod stake;
pub mod stake_daemon;
pub mod vote_duty;
pub mod voter;
pub mod stake_history;
pub mod stake_ledger;
pub mod stake_prover;
pub mod stake_signer;
pub mod store;
pub mod subaddress;
pub mod transfers;
pub mod uri;
pub mod viewkey;
pub mod wallet_rpc;

use std::fmt;

use sha3::{Digest, Sha3_256};

pub use address_book::{AddressBook, Contact};
pub use light::{connect, NodeChoice, NodeClient, PublicNodes};
pub use node::{sync, sync_until, HttpNode, NodeInfo, NodeRpc, SyncReport};
pub use free_register::{free_register, free_register_checked, free_registration_info, FreeRegInfo};
pub use prover::{check_suite, follow_node, follow_node_among, key_manifest_digest, prove, Pa2Config, Pa2Options, ProveProgress, ProverConfig};
pub use receive::{receive, receive_until, ReceiveReport};
pub use scan::{Balance, BlockRef, Note, NoteRole, PendingSpend, ScanBlock, ScanState, TransferRequest};
pub use send::{
    auto_register, auto_register_when_funded, fee_floor, is_registered, is_standard_fee, parse_amount, parse_fee, prepare_send, prepare_send_inputs, prepare_send_with, record_pending, registry_burn, resolve_address, select_inputs, standard_fee, submit,
    short_address_state, submit_and_record, submit_suite, PreparedSend, SendOptions, SendRequest, ShortState, SubmitOutcome, Submitted, MAX_MULTI_INPUTS, MAX_REGISTRATIONS,
    FEE_FLOOR, FEE_TIERS, REGISTRY_BURN, prepare_send_many, smallest_shape, Payee, SentOutput, BATCH_SHAPES, MAX_RECIPIENTS,
};
pub use store::{AddressForm, BackupFile, CapabilityForm, KdfParams, NetworkAddress, OwnerBinder, Wallet};
pub use z0_relation::WalletKeys;

/// Atoms per Z0 (`z0_core` amount unit).
pub const ATOMS_PER_COIN: u64 = 100_000_000;
/// Blocks a reward note must age before it is mature: `height + REWARD_MATURITY <= tip`.
pub const REWARD_MATURITY: u64 = 10_080;
/// The ticker, from `z0_core`.
pub const TICKER: &str = z0_core::TICKER;

#[derive(Debug)]
pub enum WalletError {
    Io(std::io::Error),
    /// Malformed wallet, backup or RPC data.
    Format(String),
    /// The passphrase did not open the wallet file or keys (or they were altered).
    WrongPassphrase,
    /// A key or backup operation failed (no secret material in the message).
    Keys(String),
    /// The node returned an error or could not be reached.
    Node(String),
    /// The node serves a different chain than the wallet was made for.
    WrongChain { wallet: String, node: String },
    /// Refused to overwrite an existing file.
    Exists(String),
    /// The request cannot run now; the message says what to do instead.
    Refused(String),
}

impl fmt::Display for WalletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "i/o error: {e}"),
            Self::Format(m) => write!(f, "bad data: {m}"),
            Self::WrongPassphrase => f.write_str("wrong passphrase (or the wallet file was altered)"),
            Self::Keys(m) => write!(f, "key error: {m}"),
            Self::Node(m) => write!(f, "node: {m}"),
            Self::WrongChain { wallet, node } => write!(f, "wrong chain: wallet is for {wallet}, node serves {node}"),
            Self::Exists(p) => write!(f, "{p} already exists; refusing to overwrite"),
            Self::Refused(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for WalletError {}

impl From<std::io::Error> for WalletError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Chain id of a network name, exactly as `z0-node` derives it (`NetworkParams::chain`):
/// the UTF-8 name, truncated or zero-padded to 32 bytes.
pub fn chain_id_for_network(network: &str) -> [u8; 32] {
    let mut id = [0u8; 32];
    let b = network.as_bytes();
    let n = b.len().min(32);
    id[..n].copy_from_slice(&b[..n]);
    id
}

/// Short display fingerprint of a capability: the short form of its z0 address
/// (`z0dev1abcdefgh...stuvwxyz`, see [`address::short_form`]). Bytes without a capability header
/// get `xxxx-xxxx-xxxx-xxxx-xxxx` (80 bits of SHA3-256). For humans comparing identities, not a
/// substitute for the full address.
pub fn fingerprint(capability: &[u8]) -> String {
    if let Some(a) = address::display_address(capability) {
        return address::short_form(&a);
    }
    let mut h = Sha3_256::new();
    h.update(b"z0.wallet.capability-fingerprint.v1");
    h.update(capability);
    let d: [u8; 32] = h.finalize().into();
    d[..10].chunks(2).map(hex::encode).collect::<Vec<_>>().join("-")
}

/// `atoms` as a decimal Z0 string with 8 fractional digits.
pub fn format_amount(atoms: u64) -> String {
    format!("{}.{:08} {}", atoms / ATOMS_PER_COIN, atoms % ATOMS_PER_COIN, TICKER)
}

/// Whether a note at `note_height` is mature at wallet tip `tip` on the dev schedule:
/// `note_height + 10080 <= tip` ([`is_mature_after`] with [`REWARD_MATURITY`]).
pub fn is_mature(note_height: u64, tip: u64) -> bool {
    is_mature_after(note_height, tip, REWARD_MATURITY)
}

/// Whether a note at `note_height` is mature at wallet tip `tip` with a reward maturity of
/// `maturity` blocks (the chain's, [`ChainTiming`]): `note_height + maturity <= tip`. (One block
/// more conservative than the ledger, which lets the note be consumed in block `tip + 1`.)
pub fn is_mature_after(note_height: u64, tip: u64, maturity: u64) -> bool {
    note_height.checked_add(maturity).is_some_and(|m| m <= tip)
}

/// The timing of a chain's emission profile, as the wallet needs it: staking epoch length,
/// reward maturity and block target time. The dev schedule is 1440 blocks / 10,080 blocks /
/// 60 s, main 2880 / 20,160 / 30 s, test 2880 / 2880 / 30 s (`z0_core` `EmissionParams`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainTiming {
    pub epoch_blocks: u64,
    pub reward_maturity: u64,
    pub block_seconds: u64,
}

impl ChainTiming {
    /// The dev schedule (also what nodes that report nothing run).
    pub fn dev() -> Self {
        Self::of(z0_core::EmissionParams::dev())
    }

    pub fn of(e: &z0_core::EmissionParams) -> Self {
        Self { epoch_blocks: e.staking_epoch_blocks, reward_maturity: e.reward_maturity_blocks, block_seconds: e.block_target_seconds }
    }

    /// The profile whose staking epoch is `epoch_blocks` long: dev (1440) or main (2880; test has
    /// the same epoch with a shorter maturity, [`Self::for_network`]). Another length keeps the
    /// profiles' rules: maturity of 7 epochs, one epoch a day.
    pub fn for_epoch_blocks(epoch_blocks: u64) -> Self {
        use z0_core::EmissionParams;
        match epoch_blocks {
            0 => Self::dev(),
            b if b == EmissionParams::dev().staking_epoch_blocks => Self::dev(),
            b if b == EmissionParams::main().staking_epoch_blocks => Self::of(EmissionParams::main()),
            b => Self { epoch_blocks: b, reward_maturity: 7 * b, block_seconds: (86_400 / b).max(1) },
        }
    }

    /// The profile with this reward maturity (what a synced wallet keeps, `ScanState::maturity`):
    /// main's or test's, otherwise the dev epoch and block time with this maturity.
    pub fn for_maturity(reward_maturity: u64) -> Self {
        use z0_core::EmissionParams;
        [EmissionParams::main(), EmissionParams::test()]
            .into_iter()
            .map(Self::of)
            .find(|t| t.reward_maturity == reward_maturity)
            .unwrap_or(Self { reward_maturity, ..Self::dev() })
    }

    /// The timing of a network whose profile its name fixes (`z0-main`, `z0-test`), whatever a
    /// node reports. `None` for dev networks.
    pub fn for_network(network: &str) -> Option<Self> {
        use z0_core::EmissionParams;
        match network {
            "z0" | "z0-main" | "z0-mainnet" => Some(Self::of(EmissionParams::main())),
            n if n.starts_with("z0-test") => Some(Self::of(EmissionParams::test())),
            _ => None,
        }
    }

    /// Ask the node: `getstakinginfo.epoch_blocks` and `reward_maturity` (the dev schedule when
    /// it does not answer).
    pub fn from_node(rpc: &mut dyn node::NodeRpc) -> Self {
        let v = rpc.call("getstakinginfo", serde_json::json!({})).unwrap_or_default();
        let field = |k: &str| v.get(k).and_then(serde_json::Value::as_u64).filter(|x| *x > 0);
        let timing = Self::for_epoch_blocks(field("epoch_blocks").unwrap_or(0));
        Self { reward_maturity: field("reward_maturity").unwrap_or(timing.reward_maturity), ..timing }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maturity_math() {
        assert!(!is_mature(1, 10_080));
        assert!(is_mature(1, 10_081));
        assert!(is_mature(0, 10_080));
        assert!(!is_mature(5, 5));
        assert!(!is_mature(u64::MAX - 5, u64::MAX));
        assert!(is_mature(u64::MAX - REWARD_MATURITY, u64::MAX));
        // Main: 2880-block epochs, 20,160-block maturity (2,880 in the one-day build), 30 s blocks.
        let main = ChainTiming::for_epoch_blocks(2880);
        let week = if z0_core::ONE_DAY { 2880 } else { 20_160 };
        assert_eq!((main.epoch_blocks, main.reward_maturity, main.block_seconds), (2880, week, 30));
        assert_eq!(ChainTiming::for_epoch_blocks(1440), ChainTiming { epoch_blocks: 1440, reward_maturity: 10_080, block_seconds: 60 });
        assert_eq!(ChainTiming::for_epoch_blocks(0), ChainTiming::dev());
        assert_eq!(ChainTiming::for_maturity(week), main);
        assert_eq!(ChainTiming::for_maturity(10_080), ChainTiming::dev());
        assert_eq!(ChainTiming::for_maturity(500).reward_maturity, 500);
        assert_eq!(ChainTiming::for_network("z0-main"), Some(main));
        assert_eq!(ChainTiming::for_network("z0-test"), Some(ChainTiming::of(z0_core::EmissionParams::test())));
        assert_eq!(ChainTiming::for_network("z0-dev"), None);
        assert!(!is_mature_after(1, week, main.reward_maturity));
        assert!(is_mature_after(1, week + 1, main.reward_maturity));
    }

    #[test]
    fn amounts_and_ids() {
        assert_eq!(format_amount(0), "0.00000000 Z0");
        assert_eq!(format_amount(123_456_789), "1.23456789 Z0");
        let id = chain_id_for_network("z0-dev");
        assert_eq!(&id[..6], b"z0-dev");
        assert!(id[6..].iter().all(|b| *b == 0));
        let f = fingerprint(b"abc");
        assert_eq!(f.len(), 24);
        assert_ne!(f, fingerprint(b"abd"));
    }
}
