//! The staking daemon (P5/P6, dev-native): attests and claims automatically for
//! every active bond in the staking keystore. It runs inside the wallet (CLI `staking-daemon`,
//! or a thread of the GUI), never inside z0d, so the node stays generic.
//!
//! Each [`StakingDaemon::step`] (called every few seconds):
//!
//! 1. reads `getstakinginfo` from the wallet's own node; the attestation context is present only
//!    inside the window of the next block's epoch E (`E*1440 + 60 ... (E+1)*1440 - 1`);
//! 2. for every keystore bond active in E that the wallet holds and the node's registry knows
//!    (others, such as bonds of an earlier chain or creations never mined, are passed over):
//!    skips it if its vote for E is already on the best
//!    chain (`getvote`), otherwise waits until a RANDOM target height inside the window (drawn
//!    once per bond and epoch, uniform over the first [`DaemonConfig::window_fraction`] of the
//!    window, so a staker's attestations do not leave at the same block every day; proposal section 5.2);
//! 3. builds the attestation + claim with the P1 transport against the node's context: the
//!    bond's membership path under the epoch's snapshot anchor (`getnotepath` at `E*1440`), a
//!    claim of exactly `floor(D*B/W_elig)` to the bond's fresh claim capability for E, and a
//!    session key, claim serial and blinding DERIVED from the bond secrets, the epoch and the
//!    checkpoint, so the statement for one checkpoint is always the same message;
//! 4. signs it through the anti-double-sign journal ([`crate::stake_signer`] /
//!    [`crate::stake_history`]): reserve `(chain, duty, E, bond) -> (vote nullifier, checkpoint,
//!    message)` with fsync BEFORE the signature exists; a different checkpoint for the same
//!    epoch and bond is refused forever (also after a crash, a reorg or a restart);
//! 5. checks the transport against the relation locally and submits it (`submitattestation`; the
//!    node relays it along the Dandelion stem). A node that verifies OpenVM stake proofs (P2)
//!    gets a proof of the stake guest instead ([`StakingDaemon::set_prover`],
//!    [`crate::stake_prover`]): the transport stays on this machine; proving takes minutes and
//!    blocks the step (the window is about a day long).
//!
//! # Anti-double-sign
//!
//! * **Crash between sign and submit:** the next step rebuilds the identical statement (it is
//!   deterministic given the checkpoint), the journal accepts it as idempotent, and it is
//!   submitted. Signatures are hedged (randomized), the signed MESSAGE is not.
//! * **Reorg to another checkpoint for E:** the journal refuses; the bond misses epoch E's
//!   reward instead of equivocating (which would forfeit the whole bond).
//! * **Restore / lost or rolled back journal:** the daemon records the journal tip in its own
//!   encrypted log (`<wallet>.staking-log`). On start it opens the journal at that tip; if the
//!   journal is missing, damaged, or does not contain the tip (rolled back or replaced), it is
//!   moved aside and a NEW journal is started with a restore barrier at the current epoch
//!   (the epoch of the node's next block, plus one when the node's tip block is old; never the
//!   wall clock since genesis). A journal that cannot be read at all (a file error, not damage)
//!   is left in place and the start fails; the next start tries again. An epoch at or below the
//!   barrier is never signed from this journal on a chain whose registrations name their bond
//!   (`bond_forfeit`), nor with a third-party node, whose word on the vote and the checkpoint is
//!   not enough. With the wallet's own node it is handled by the restore check: the bond's vote
//!   for it is looked up on chain, a vote means an earlier copy of the keys did it and it is
//!   left alone, and with no vote it is signed late in its window, after any vote of another
//!   copy has had time to land, with one more look at the chain right before signing. An
//!   attestation for a past epoch names a settled checkpoint, so two copies of the keys build
//!   the same statement.
//! * **On-chain check:** before signing, the bond's vote nullifier for E is looked up; a vote on
//!   the best chain means E is done.
//! * **Not covered:** the same staking keys running on TWO machines at once. Each has its own
//!   journal; if their nodes see different checkpoints for one epoch, both sign and the bond is
//!   slashed. While their nodes agree, both build the same statement and the second is only a
//!   repeat. A vote on chain that this journal never reserved means another machine: the step
//!   reports it ([`StepReport::elsewhere`]) and the bond attests only late in the window for
//!   [`ELSEWHERE_EPOCHS`] epochs, after the other machine. (Finality votes are covered: see
//!   [`crate::vote_duty`], one registered key per bond and period.)
//!
//! # Finality (S2a)
//!
//! When the node reports `getfinality.enabled`, every step also
//! * registers each active bond's weekly key for the next week in the week before
//!   (`getfinality.weekly.registration`) and, when the bond has none for this week yet, one
//!   for this week that votes from the next epoch (`current_registration`): a wallet first
//!   opened mid-week waits one epoch, not one week
//! * when a bond's weekly key was ejected (proven double or surround vote), registers its
//!   per-period keys for the rest of that week, its own even when a paired voter held the
//!   weekly key, and goes back to weekly keys with the next week's registration
//! * registers each active bond's session key for the key periods the next block may register
//!   (`getfinality.registration`): an attestation with duty `session_key_duty_id(q)`, the
//!   session key derived by [`crate::vote_duty`] (bond secrets, period, installation id), and a
//!   throwaway claim capability, serial and blinding derived per period (the claim is never
//!   paid). With `getfinality.params.bond_forfeit` the registration names the bond: checkpoint
//!   id = its end tag, ended root pinned to that tag. It goes through the same
//!   reservation journal (duty q is its own reservation key);
//! * runs the voting duty ([`crate::vote_duty::VoteDuty`], journal `<wallet>.votes`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};
use z0_core::Amount;
use z0_crypto::AuthorizationKey;
use z0_ledger::finality::{key_id, WEEK_EPOCHS};
use z0_relation::{ChainId, Digest64, MerklePath};
use z0_stake::{
    check_transport_attestation_for_duty, checkpoint_duty_id, claim_amount, claim_share, voter_binding_message, VoterBinding, decode_transport_attestation_input, encode_private_transport_attestation,
    AttestationContext, AttestationStatement, AttestationWitness, BondNote, ClaimOpening, TransportAttestationContext, StakeSecret,
    EPOCH_BLOCKS,
};
use zeroize::Zeroizing;

use crate::node::{CallFailure, NodeRpc};
use crate::scan::hex64;
use crate::stake::{daemon_log_path, journal_path, open_file, read_keystore, rfield, rsiblings, seal_file, staking_info, HeldBonds, HotBond, StakingInfo};
use crate::stake_history::{HistoryError, HistoryTip, ReservationKey, StakeHistory};
use crate::stake_signer::{RestrictedStakeSigner, SigningError};
use crate::vote_duty::{KeyTerm, NodeLimit, RegistrationQueue, VoteDuty, VoteJournal, VoterBond};
use crate::WalletError;

const SESSION_DOMAIN: &[u8] = b"z0.wallet.stake-attestation.v1";
/// Events kept in the daemon log.
pub const MAX_EVENTS: usize = 4096;

/// The step message when another installation of the same keys attested a bond.
pub const ATTESTED_ELSEWHERE: &str = "attested from another computer with these keys; run auto attest on one computer only";
/// A vote for an epoch at or below the restore barrier is already on chain.
pub const ATTESTED_BEFORE_RESTORE: &str = "already attested before the restore; not signed again";
/// The third-party node is further than the headers this wallet has checked.
pub const AHEAD_OF_WALLET: &str = "the node is ahead of the chain this wallet has checked; sync the wallet first";

/// Daemon policy (not consensus).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DaemonConfig {
    /// Random submission target: uniform over the first `window_fraction` of the window
    /// (0 = at the window start, for tests; default 0.5 leaves half the window for retries).
    pub window_fraction: f64,
    /// Resubmit an attestation that is not on chain this many blocks after submitting it.
    pub resubmit_after_blocks: u64,
    /// Sleep between steps in [`StakingDaemon::run`].
    pub poll: Duration,
    /// The height the wallet has checked ([`StakingDaemon::set_checked_height`]).
    pub checked_height: Option<u64>,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self { window_fraction: 0.5, resubmit_after_blocks: 30, poll: Duration::from_secs(10), checked_height: None }
    }
}

/// One thing the daemon did for a bond and epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestEvent {
    pub epoch: u64,
    pub bond: u32,
    /// `submitted`, `included`, `refused`, `barrier`, `failed`.
    pub status: String,
    /// Hex checkpoint id (first 16 bytes).
    pub checkpoint: String,
    pub claim_amount: u64,
    /// Hex claim note commitment.
    pub claim_commitment: String,
    /// Node height when it happened.
    pub height: u64,
    pub detail: String,
}

/// The daemon's encrypted log (`<wallet>.staking-log`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonLog {
    /// Last journal tip this daemon saw (entries, hex digest).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub journal_tip: Option<(u64, String)>,
    /// Restore barrier of the current journal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub barrier: Option<u64>,
    #[serde(default)]
    pub events: Vec<AttestEvent>,
    /// The voting key each claim of an open epoch was built with.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bindings: Vec<SavedBinding>,
}

/// The voting key and signature a claim names, kept so the claim built again for the same
/// checkpoint is the same statement: the journal signs one statement per bond and epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedBinding {
    pub epoch: u64,
    pub bond: u32,
    /// Hex checkpoint id.
    pub checkpoint: String,
    /// Hex key id.
    pub key_id: String,
    /// Hex signature.
    pub signature: String,
    pub voted: u64,
    pub periods: u64,
}

impl DaemonLog {
    fn tip(&self) -> Option<HistoryTip> {
        let (entries, digest) = self.journal_tip.as_ref()?;
        Some(HistoryTip { entries: *entries, digest: hex::decode(digest).ok()?.try_into().ok()? })
    }

    fn last(&self, bond: u32, epoch: u64) -> Option<&AttestEvent> {
        self.events.iter().rev().find(|e| e.bond == bond && e.epoch == epoch)
    }

    fn push(&mut self, e: AttestEvent) {
        self.events.push(e);
        if self.events.len() > MAX_EVENTS {
            let extra = self.events.len() - MAX_EVENTS;
            self.events.drain(..extra);
        }
    }
}

/// Read the daemon log (empty if absent).
pub fn read_daemon_log(wallet_path: &Path, key: &[u8; 32], chain: &ChainId) -> Result<DaemonLog, WalletError> {
    match std::fs::read(daemon_log_path(wallet_path)) {
        Ok(bytes) => {
            let plain = open_file(key, chain, b"daemon-log", &bytes)?;
            serde_json::from_slice(&plain).map_err(|e| WalletError::Format(format!("staking log: {e}")))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(DaemonLog::default()),
        Err(e) => Err(e.into()),
    }
}

/// How the daemon started.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StartReport {
    /// A new journal was started (first use, restore, or a missing/damaged/rolled-back one).
    pub new_journal: bool,
    /// Its restore barrier (no signing at or below this epoch).
    pub barrier: Option<u64>,
    /// What was found, for the user.
    pub note: String,
}

/// What one step did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StepReport {
    pub height: u64,
    /// Epoch of the next block.
    pub epoch: u64,
    pub window: (u64, u64),
    pub window_open: bool,
    /// Bonds active in `epoch`.
    pub active_bonds: usize,
    /// `(bond, epoch, claim amount)` submitted in this step.
    pub submitted: Vec<(u32, u64, u64)>,
    /// `(bond, target height)` still waiting for their random target.
    pub waiting: Vec<(u32, u64)>,
    pub messages: Vec<String>,
    /// Bonds whose vote another installation of these keys put on chain in this or the last
    /// [`ELSEWHERE_EPOCHS`] epochs.
    pub elsewhere: Vec<u32>,
    /// `(bond, epoch)` left alone because of the restore barrier.
    pub skipped: Vec<(u32, u64)>,
}

/// After a vote of another installation, a bond attests only in the part of the window after
/// the random targets ([`DaemonConfig::window_fraction`]) for this many epochs: the other
/// computer, if it still runs, has attested by then and this one leaves the epoch to it.
pub const ELSEWHERE_EPOCHS: u64 = 2;

/// The running daemon: holds the keystore key and the journal (file-locked: one daemon per
/// wallet).
pub struct StakingDaemon {
    /// External OpenVM prover for nodes that verify stake proofs (P2).
    prover: Option<crate::stake_prover::StakeProver>,
    wallet_path: PathBuf,
    chain: ChainId,
    key: Zeroizing<[u8; 32]>,
    signer: RestrictedStakeSigner,
    log: DaemonLog,
    targets: BTreeMap<(u32, u64), u64>,
    cfg: DaemonConfig,
    rand: fn() -> f64,
    /// Finality voting duty (when the node has finality).
    votes: Option<VoteDuty>,
    /// The chain's staking epoch length (`getstakinginfo.epoch_blocks`: 1440 dev, 2880 main).
    epoch_blocks: u64,
    /// The session-key registration being proven on the worker thread (at most one).
    registration: Option<RegistrationJob>,
    /// Registration prover override (tests, custom provers); runs on the worker thread.
    registration_prove: Option<RegistrationProve>,
    /// The chain has open-ended bonds (stake statement v3): attestations name the ended set.
    open_bonds: bool,
    /// The ended set fetched this step: `(epoch, root, set)`.
    ended: Option<(u64, Digest64, z0_stake::EndedSet)>,
    /// Registrations name their bond (`getfinality.params.bond_forfeit`).
    bond_forfeit: bool,
    /// The wallet's bonds: keystore entries outside them are passed over.
    held: Option<HeldBonds>,
    /// Commitments the registry held in this epoch: `(epoch, set)`.
    registered: (u64, BTreeSet<String>),
    /// A paired voter that holds the weekly keys (`<wallet>.voter`).
    pairing: Option<crate::voter::Pairing>,
    /// Bond -> the last epoch another installation attested it.
    elsewhere: BTreeMap<u32, u64>,
    /// (bond, week) whose weekly key another installation registered first.
    weekly_taken: BTreeSet<(u32, u64)>,
    /// Registrations that failed -> the height they did: the others go first for a while.
    failed: Vec<((u32, KeyTerm), u64)>,
    /// (bond, epoch) without a counted vote of the bond's keys -> the height the node said so.
    unpaid: BTreeMap<(u32, u64), u64>,
    /// (bond, epoch) whose claim the node refused -> the height it did.
    refused: BTreeMap<(u32, u64), u64>,
    /// The height the wallet has checked, and when it had.
    checked: Option<(u64, Instant)>,
}

/// Proves one session-key registration: `(transport, duty, cancel) -> (proof, suite)`. Runs on
/// the daemon's worker thread, holding the prover slot.
pub type RegistrationProve = Arc<dyn Fn(&[u8], &[u8; 32], &AtomicBool) -> Result<(Vec<u8>, u16), WalletError> + Send + Sync>;

/// The finality voting key an attestation names, with the key periods it voted in the epoch
/// before (of `periods`), which set the claim.
struct ClaimBinding {
    key_id: Digest64,
    signature: Vec<u8>,
    voted: u64,
    periods: u64,
}

/// Key periods open for registration that are taken from one node answer (each costs a call).
const MAX_OPEN_PERIODS: usize = 256;

/// Blocks until a registration that failed is tried again.
const REGISTRATION_RETRY: u64 = 10;

/// Epochs a saved binding is kept: past the longest claim window.
const BINDING_EPOCHS: u64 = 8;

/// Worker thread -> daemon.
enum WorkerMsg {
    /// The worker holds the prover slot: the daemon builds the witness now and sends it.
    SlotHeld,
    Proved(Result<(Vec<u8>, u16), WalletError>),
}

/// A registration proof on the worker thread. The worker takes the prover slot (waiting as long
/// as it takes), the daemon then builds the witness in its own step (so the witness is never
/// older than the slot) and the worker proves it. The steps in between keep voting. Dropping the
/// job cancels it: the worker stops proving and releases the slot.
struct RegistrationJob {
    bond: u32,
    term: KeyTerm,
    period: u64,
    window: (u64, u64),
    to_worker: Option<Sender<Zeroizing<Vec<u8>>>>,
    statement: Option<Vec<u8>>,
    from_worker: Receiver<WorkerMsg>,
    cancel: Arc<AtomicBool>,
}

impl Drop for RegistrationJob {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

fn unit_random() -> f64 {
    let mut b = [0u8; 8];
    if getrandom::fill(&mut b).is_err() {
        return 0.0;
    }
    (u64::from_be_bytes(b) >> 11) as f64 / (1u64 << 53) as f64
}

fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn derived32(parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha3_256::new();
    for p in parts {
        h.update((p.len() as u32).to_be_bytes());
        h.update(p);
    }
    Zeroizing::new(h.finalize().into())
}

fn history_err(e: HistoryError) -> WalletError {
    WalletError::Format(format!("anti-double-sign journal: {e}"))
}

impl StakingDaemon {
    /// Open the journal for `wallet_path` (see the module docs for the restore rule) and
    /// return the daemon. `key` is the keystore key `K_s`.
    pub fn start(wallet_path: &Path, key: Zeroizing<[u8; 32]>, chain: ChainId, rpc: &mut dyn NodeRpc, cfg: DaemonConfig) -> Result<(Self, StartReport), WalletError> {
        Self::start_with_rng(wallet_path, key, chain, rpc, cfg, unit_random)
    }

    /// As [`start`](Self::start) with a given source of uniform `[0, 1)` numbers (tests).
    pub fn start_with_rng(wallet_path: &Path, key: Zeroizing<[u8; 32]>, chain: ChainId, rpc: &mut dyn NodeRpc, cfg: DaemonConfig, rand: fn() -> f64) -> Result<(Self, StartReport), WalletError> {
        let mut log = read_daemon_log(wallet_path, &key, &chain)?;
        let info = staking_info(rpc)?;
        let jp = journal_path(wallet_path);
        let mut report = StartReport::default();
        let opened = if jp.exists() {
            let r = match log.tip() {
                Some(tip) => StakeHistory::open(&jp, Some(tip)),
                None => StakeHistory::open_self_anchored(&jp),
            };
            match r {
                Ok(h) => {
                    report.note = format!("anti-double-sign journal opened ({} records)", h.len());
                    Some(h)
                }
                Err(HistoryError::Busy) => return Err(WalletError::Format("another staking daemon is already running for this wallet (its journal is locked)".into())),
                Err(HistoryError::Io(e)) => return Err(WalletError::Format(format!("anti-double-sign journal could not be read ({e}); it is kept and tried again next time"))),
                Err(e) => {
                    let aside = jp.with_extension(format!("stakesign.broken-{}", now_unix()));
                    std::fs::rename(&jp, &aside)?;
                    report.note = format!("anti-double-sign journal refused ({e}); moved to {} and restarted with a restore barrier", aside.display());
                    None
                }
            }
        } else {
            if log.tip().is_some() {
                report.note = "anti-double-sign journal missing (restore?): restarted with a restore barrier".into();
            } else {
                report.note = "new anti-double-sign journal with a restore barrier at the current epoch".into();
            }
            None
        };
        let history = match opened {
            Some(h) => h,
            None => {
                let limit = node_limit(rpc, cfg.checked_height.map(|h| (h, Instant::now())));
                if let Some(l) = limit {
                    if !admits(&l, &info)? {
                        return Err(WalletError::Refused(AHEAD_OF_WALLET.into()));
                    }
                }
                let mut barrier = Self::barrier_epoch(rpc, &info)?.max(limit.map_or(0, |l| l.epoch_of(l.checked + 1)));
                let mut h = StakeHistory::create_new(&jp).map_err(history_err)?;
                if log.tip().is_none() {
                    // The first journal of this installation (no daemon log either): bonds that
                    // `stake` created here have never signed, so their first epochs stay open.
                    let ks = read_keystore(wallet_path, &key, &chain).unwrap_or_default();
                    barrier = first_journal_barrier(&ks, barrier);
                }
                h.add_barrier(chain, barrier).map_err(history_err)?;
                log.barrier = Some(barrier);
                report.new_journal = true;
                report.barrier = Some(barrier);
                h
            }
        };
        if report.barrier.is_none() {
            report.barrier = history.barrier(&chain);
            log.barrier = report.barrier;
        }
        let tip = history.tip();
        log.journal_tip = Some((tip.entries, hex::encode(tip.digest)));
        let fin = rpc.call("getfinality", json!({})).ok();
        let finality = fin.as_ref().and_then(|f| f.get("enabled").and_then(Value::as_bool)).unwrap_or(false);
        let bond_forfeit = fin.as_ref().is_some_and(names_bond);
        let votes = if finality {
            let journal = VoteJournal::open_or_create(&wallet_path.with_extension("votes"), chain)?;
            Some(VoteDuty::new(chain, journal).with_queue(RegistrationQueue::open(&wallet_path.with_extension("registrations"))?))
        } else {
            None
        };
        let epoch_blocks = if info.epoch_blocks == 0 { EPOCH_BLOCKS } else { info.epoch_blocks };
        let d = Self { wallet_path: wallet_path.to_path_buf(), chain, key, signer: RestrictedStakeSigner::from_history(history), log, targets: BTreeMap::new(), cfg, rand, prover: None, votes, epoch_blocks, registration: None, registration_prove: None, open_bonds: false, ended: None, bond_forfeit, held: None, registered: (0, BTreeSet::new()), pairing: None, elsewhere: BTreeMap::new(), weekly_taken: BTreeSet::new(), failed: Vec::new(), unpaid: BTreeMap::new(), refused: BTreeMap::new(), checked: cfg.checked_height.map(|h| (h, Instant::now())) };
        d.save_log()?;
        Ok((d, report))
    }

    /// The restore barrier for a new journal: the epoch of the node's next block (its HEIGHT,
    /// never the wall clock since genesis: a test kit's or a paused chain's clock epoch runs
    /// ahead of its blocks and would skip epochs the chain has not reached). Raised by up to one
    /// epoch when the node's own tip block is old ([`barrier_from_tip`]: its age in blocks of
    /// the profile's target time, ignored below [`SYNCED_TIP_AGE_BLOCKS`]).
    fn barrier_epoch(rpc: &mut dyn NodeRpc, info: &StakingInfo) -> Result<u64, WalletError> {
        let eb = if info.epoch_blocks == 0 { EPOCH_BLOCKS } else { info.epoch_blocks };
        let tip_time = rpc
            .call("getblocks", json!({"from": info.height, "count": 1}))
            .ok()
            .and_then(|v| v.get("blocks").and_then(Value::as_array).and_then(|b| b.first()).and_then(|b| b.get("time")).and_then(Value::as_u64));
        let secs = crate::ChainTiming::for_epoch_blocks(eb).block_seconds;
        Ok(match tip_time {
            Some(t) => barrier_from_tip(info.epoch, info.height, now_unix().saturating_sub(t) / secs, eb),
            None => info.epoch,
        })
    }

    /// The ended set of `epoch` (stake statement v3), fetched once per step: `None` on a chain
    /// with fixed-term bonds.
    fn ended_for(&mut self, rpc: &mut dyn NodeRpc, epoch: u64) -> Result<Option<(Digest64, &z0_stake::EndedSet)>, WalletError> {
        if !self.open_bonds {
            return Ok(None);
        }
        if self.ended.as_ref().is_none_or(|(e, _, _)| *e != epoch) {
            let v = rpc.call("getendedset", json!({"epoch": epoch}))?;
            let bad = || WalletError::Format("node response: getendedset".into());
            let tags = v.get("tags").and_then(Value::as_array).ok_or_else(bad)?.iter().map(|t| t.as_str().ok_or_else(bad).and_then(|s| hex64(s, "ended tag"))).collect::<Result<Vec<_>, _>>()?;
            let set = z0_stake::EndedSet::from_tags(tags.iter());
            let root = set.root(&self.chain);
            if v.get("root").and_then(Value::as_str).is_none_or(|r| r != hex::encode(root)) {
                return Err(WalletError::Format(format!("the node's ended set of epoch {epoch} does not match its root")));
            }
            self.ended = Some((epoch, root, set));
        }
        Ok(self.ended.as_ref().map(|(_, r, s)| (*r, s)))
    }

    /// Whether the node's registry holds `hb`. A node answer of its own (unknown commitment)
    /// means no; a failed call fails the step.
    fn registered(&mut self, rpc: &mut dyn NodeRpc, hb: &HotBond, epoch: u64) -> Result<bool, WalletError> {
        if self.registered.0 != epoch {
            self.registered = (epoch, BTreeSet::new());
        }
        if self.registered.1.contains(&hb.commitment) {
            return Ok(true);
        }
        if rpc.third_party() {
            let known = crate::stake::in_registry(rpc, &hb.commitment)?;
            if known {
                self.registered.1.insert(hb.commitment.clone());
            }
            return Ok(known);
        }
        match rpc.request("getbond", json!({"commitment": hb.commitment})) {
            Ok(_) => {
                self.registered.1.insert(hb.commitment.clone());
                Ok(true)
            }
            Err(CallFailure::Answer(_)) => Ok(false),
            Err(e) => Err(e.into_error()),
        }
    }

    /// The path of `hb` under the anchor at `height`. A third-party node is asked for the paths of
    /// the bond's whole group ([`crate::stake::bond_group`]).
    fn bond_path(&self, rpc: &mut dyn NodeRpc, hb: &HotBond, height: u64) -> Result<Value, WalletError> {
        let group = if rpc.third_party() { crate::stake::bond_group(rpc, &hb.commitment, height)? } else { vec![hb.commitment.clone()] };
        let mut own = Value::Null;
        for c in group {
            let path = rpc.call("getnotepath", json!({"commitment": c, "anchor_height": height}))?;
            if c == hb.commitment {
                own = path;
            }
        }
        Ok(own)
    }

    /// Whether `hb` was unstaked (its end tag is in the ended set of `epoch`): it attests no more.
    fn is_ended(&mut self, rpc: &mut dyn NodeRpc, hb: &HotBond, epoch: u64) -> Result<bool, WalletError> {
        let chain = self.chain;
        match self.ended_for(rpc, epoch)? {
            None => Ok(false),
            Some((_, set)) => Ok(set.contains(&hot_end_tag(hb, &chain)?)),
        }
    }

    /// The prover slot for a stake proof of `ctx` (none without a prover). Taken before the
    /// witness is built; after a wait the node must still accept `ctx`, as the current epoch's or
    /// as a late one's.
    fn take_slot(&self, rpc: &mut dyn NodeRpc, ctx: &TransportAttestationContext) -> Result<crate::prover_slot::SlotGuard, WalletError> {
        let slot = self.prover.as_ref().map(|p| p.slot.clone()).unwrap_or_default();
        let mut waited = false;
        let guard = slot.acquire(&mut || waited = true)?;
        if waited {
            let now = staking_info(rpc)?;
            if now.context_of(ctx.epoch).map(|c| c.checkpoint_id) != Some(ctx.checkpoint_id) {
                return Err(WalletError::Format("the attestation context changed while waiting for the prover slot; retried at the next step".into()));
            }
        }
        Ok(guard)
    }

    /// The bonds the wallet holds ([`HeldBonds::of`]); keystore entries outside them are passed
    /// over. `None` checks the registry only.
    pub fn set_held_bonds(&mut self, held: Option<HeldBonds>) {
        self.held = held;
    }

    /// The height the wallet has checked itself. A third-party node is not followed further than
    /// that and the time since allow.
    pub fn set_checked_height(&mut self, height: u64) {
        self.checked = Some((height, Instant::now()));
    }

    /// Prove attestations with the external OpenVM prover (needed when the node verifies
    /// OpenVM stake proofs; ignored for a dev-native node).
    pub fn set_prover(&mut self, prover: Option<crate::stake_prover::StakeProver>) {
        self.prover = prover;
    }

    /// Prove session-key registrations with `prove` (on the worker thread, under the prover
    /// slot) instead of the stake prover. Tests use it to stand in for a slow prover.
    pub fn set_registration_prover(&mut self, prove: Option<RegistrationProve>) {
        self.registration_prove = prove;
    }

    /// The (bond, key period) whose registration is being proven on the worker thread.
    pub fn registration_in_flight(&self) -> Option<(u32, u64)> {
        self.registration.as_ref().map(|j| (j.bond, j.period))
    }

    pub fn log(&self) -> &DaemonLog {
        &self.log
    }

    /// The wallet file this daemon attests for.
    pub fn wallet_path(&self) -> &Path {
        &self.wallet_path
    }

    pub fn barrier(&self) -> Option<u64> {
        self.signer.history().barrier(&self.chain)
    }

    fn save_log(&self) -> Result<(), WalletError> {
        let plain = Zeroizing::new(serde_json::to_vec(&self.log).expect("log serializes"));
        crate::store::write_private(&daemon_log_path(&self.wallet_path), &seal_file(&self.key, &self.chain, b"daemon-log", &plain)?)
    }

    /// The binding the claim of `bond` for `epoch` and `checkpoint` was built with before.
    fn saved_binding(&self, bond: u32, epoch: u64, checkpoint: &Digest64) -> Option<ClaimBinding> {
        let s = self.log.bindings.iter().find(|s| s.bond == bond && s.epoch == epoch && s.checkpoint == hex::encode(checkpoint))?;
        Some(ClaimBinding { key_id: hex::decode(&s.key_id).ok()?.try_into().ok()?, signature: hex::decode(&s.signature).ok()?, voted: s.voted, periods: s.periods })
    }

    /// Keeps `b` for the claim of `bond` for `epoch`, on disk before the claim is signed.
    /// Bindings of epochs whose claim window is over are dropped.
    fn save_binding(&mut self, bond: u32, epoch: u64, checkpoint: &Digest64, b: &ClaimBinding) -> Result<(), WalletError> {
        self.log.bindings.retain(|s| s.epoch + BINDING_EPOCHS >= epoch && !(s.bond == bond && s.epoch == epoch));
        self.log.bindings.push(SavedBinding {
            epoch,
            bond,
            checkpoint: hex::encode(checkpoint),
            key_id: hex::encode(b.key_id),
            signature: hex::encode(&b.signature),
            voted: b.voted,
            periods: b.periods,
        });
        self.save_log()
    }

    fn event(&mut self, hb: &HotBond, epoch: u64, status: &str, checkpoint: &Digest64, height: u64, detail: impl Into<String>) {
        self.log.push(AttestEvent {
            epoch,
            bond: hb.index,
            status: status.into(),
            checkpoint: hex::encode(&checkpoint[..16]),
            claim_amount: 0,
            claim_commitment: String::new(),
            height,
            detail: detail.into(),
        });
    }

    /// One poll: attest for every due bond. Errors of one bond are reported in the step's
    /// messages and the log; only node or file errors fail the step.
    pub fn step(&mut self, rpc: &mut dyn NodeRpc) -> Result<StepReport, WalletError> {
        self.step_until(rpc, &AtomicBool::new(false))
    }

    /// As [`Self::step`]; setting `cancel` stops a running prover (the attestation is retried
    /// on the next step).
    pub fn step_until(&mut self, rpc: &mut dyn NodeRpc, cancel: &AtomicBool) -> Result<StepReport, WalletError> {
        let info = staking_info(rpc)?;
        if info.epoch_blocks > 0 {
            self.epoch_blocks = info.epoch_blocks;
        }
        self.open_bonds = info.open_bonds;
        self.ended = None;
        let mut rep = StepReport { height: info.height, epoch: info.epoch, window: (info.window_first, info.window_last), window_open: info.context.is_some(), ..Default::default() };
        if !info.enabled {
            rep.messages.push("the node does not accept stake transactions (no stake verifier)".into());
            return Ok(rep);
        }
        let limit = node_limit(rpc, self.checked);
        if let Some(l) = limit {
            if !admits(&l, &info)? {
                rep.messages.push(AHEAD_OF_WALLET.into());
                return Ok(rep);
            }
        }
        if let Some(v) = self.votes.as_mut() {
            v.set_limit(limit);
        }
        let mut ks = read_keystore(&self.wallet_path, &self.key, &self.chain)?;
        let epoch = info.epoch;
        if let Some(held) = &self.held {
            ks.bonds.retain(|hb| held.holds(hb));
        }
        let mut known = Vec::with_capacity(ks.bonds.len());
        for hb in std::mem::take(&mut ks.bonds) {
            if !(hb.activation_epoch <= epoch && epoch < hb.unlock_epoch) || self.registered(rpc, &hb, epoch)? {
                known.push(hb);
            }
        }
        ks.bonds = known;
        // Unstaked open-ended bonds (their request took effect) attest and register no more.
        let mut ended = Vec::new();
        if info.open_bonds {
            let mut live = Vec::with_capacity(ks.bonds.len());
            for hb in std::mem::take(&mut ks.bonds) {
                if hb.activation_epoch <= epoch && self.is_ended(rpc, &hb, epoch)? {
                    ended.push(hb);
                } else {
                    live.push(hb);
                }
            }
            ks.bonds = live;
        }
        let duty = checkpoint_duty_id();
        let mut changed = false;
        if cancel.load(Ordering::Relaxed) {
            self.registration = None;
        }
        // Votes first: they are signatures only, and a vote that waits behind a proof leaves a
        // checkpoint slot without its link (a checkpoint is final only on a link s -> s+1).
        // The keys a bond registered before it ended keep their weight in the quorum's
        // denominator until their term ends (a weekly key: its whole week), so they still vote.
        let voters = if self.votes.is_some() {
            let active = ks.bonds.iter().filter(|b| b.activation_epoch <= epoch && epoch < b.unlock_epoch);
            let over = ks.bonds.iter().filter(|b| b.activation_epoch <= epoch && epoch >= b.unlock_epoch);
            let n = active.clone().count();
            let mut voters = active.chain(&ended).chain(over).map(voter_bond).collect::<Result<Vec<_>, _>>()?;
            self.vote(rpc, &voters, &mut rep)?;
            voters.truncate(n);
            Some(voters)
        } else {
            None
        };
        for hb in ks.bonds.iter().filter(|b| b.activation_epoch <= epoch && epoch < b.unlock_epoch) {
            rep.active_bonds += 1;
            // Epochs still open behind the current one first, oldest first, at once: their
            // windows close soonest and a wallet opened once a week collects them all.
            for (e, ctx) in info.late.iter().filter(|(e, _)| hb.activation_epoch <= *e && *e < hb.unlock_epoch) {
                let late = StakingInfo { epoch: *e, context: Some(ctx.clone()), window_first: info.height + 1, window_last: info.height + 1, ..info.clone() };
                match self.attest_bond(rpc, &late, hb, &duty, &mut rep, cancel) {
                    Ok(c) => changed |= c,
                    Err(err) => {
                        rep.messages.push(format!("bond #{} epoch {e}: {err}", hb.index));
                        if self.log.last(hb.index, *e).is_none_or(|l| l.status != "failed" || l.detail != err.to_string()) {
                            self.event(hb, *e, "failed", &ctx.checkpoint_id, info.height, err.to_string());
                            changed = true;
                        }
                    }
                }
            }
            match self.attest_bond(rpc, &info, hb, &duty, &mut rep, cancel) {
                Ok(c) => changed |= c,
                Err(e) => {
                    let cp = info.context.as_ref().map_or([0; 64], |c| c.checkpoint_id);
                    rep.messages.push(format!("bond #{} epoch {epoch}: {e}", hb.index));
                    if self.log.last(hb.index, epoch).is_none_or(|l| l.status != "failed" || l.detail != e.to_string()) {
                        self.event(hb, epoch, "failed", &cp, info.height, e.to_string());
                        changed = true;
                    }
                }
            }
        }
        if let Some(voters) = voters {
            let active: Vec<&HotBond> = ks.bonds.iter().filter(|b| b.activation_epoch <= epoch && epoch < b.unlock_epoch).collect();
            self.registrations(rpc, &info, &active, &voters, &mut rep, cancel)?;
        }
        rep.elsewhere = self.elsewhere.iter().filter(|(_, e)| **e + ELSEWHERE_EPOCHS >= epoch).map(|(b, _)| *b).collect();
        let tip = self.signer.history().tip();
        let tip = Some((tip.entries, hex::encode(tip.digest)));
        if tip != self.log.journal_tip {
            self.log.journal_tip = tip;
            changed = true;
        }
        if changed {
            self.save_log()?;
        }
        Ok(rep)
    }

    /// Release due registrations and sign the node's vote target with every registered key.
    fn vote(&mut self, rpc: &mut dyn NodeRpc, voters: &[VoterBond], rep: &mut StepReport) -> Result<(), WalletError> {
        let duty = self.votes.as_mut().expect("checked");
        let r = duty.step(rpc, voters)?;
        rep.messages.extend(r.notes);
        for label in &r.period_keys {
            rep.messages.push(format!("bond #{label}: still votes with per-period keys; weekly keys take over from its next weekly registration"));
        }
        for (label, status) in r.bonds {
            if status != "not registered by this installation" {
                rep.messages.push(format!("bond #{label} vote: {status}"));
            }
        }
        Ok(())
    }

    /// Whether registrations are proven on the worker thread: always with a stake prover (or a
    /// registration prover override). A dev-native node's "proof" is the transport itself, so
    /// there a step proves the whole open window inline.
    fn threaded_registrations(&self) -> bool {
        self.prover.is_some() || self.registration_prove.is_some()
    }

    /// Register session keys for the open key periods: prove ahead every registration the open
    /// window allows (up to a day), queued for a random release height each; the voting duty
    /// releases them. Threaded: one proof at a time on the worker thread, nearest deadline
    /// first; a step only hands over work and collects results, so it never waits for the
    /// prover or its slot.
    fn registrations(&mut self, rpc: &mut dyn NodeRpc, info: &StakingInfo, active: &[&HotBond], voters: &[VoterBond], rep: &mut StepReport, cancel: &AtomicBool) -> Result<(), WalletError> {
        let threaded = self.threaded_registrations();
        if threaded {
            self.poll_registration(rpc, info.height, active, voters, rep)?;
            if self.registration.is_some() {
                return Ok(());
            }
            self.failed.retain(|(_, h)| info.height < h + REGISTRATION_RETRY);
        }
        let fin = rpc.call("getfinality", json!({}))?;
        self.bond_forfeit = names_bond(&fin);
        let next = info.height + 1;
        let limit = node_limit(rpc, self.checked);
        let in_reach = |term: KeyTerm, last: u64| limit.is_none_or(|l| l.may_register(term) && last <= l.last_deadline());
        // This week's key (voting from the next epoch) first, then next week's.
        for w in weekly_windows(&fin)?.into_iter().filter(|w| w.last >= next && in_reach(KeyTerm::Week(w.week), w.last)) {
            let keys = rpc.call("getvotekeys", json!({"period": w.first_period}))?;
            let term = KeyTerm::Week(w.week);
            self.fetch_voter_keys(w.week, active, rep)?;
            // Without the voter's key, register the wallet's own once the window is nearly over.
            let last_day = next + self.epoch_blocks >= w.last;
            for (hb, vb) in active.iter().zip(voters) {
                // The week's keys are proven against an older epoch: a bond that was not active
                // then has none this week and votes with per-period keys.
                if hb.activation_epoch > w.context.epoch || self.has_failed(hb.index, term) {
                    continue;
                }
                let duty = self.votes.as_ref().expect("checked");
                let theirs = self.pairing.as_ref().and_then(|p| p.key(w.week, hb.index));
                if duty.queue().is_some_and(|qu| qu.contains_week(hb.index, w.week))
                    || has_key(&keys, &duty.term_public_key(vb, term))
                    || theirs.as_ref().is_some_and(|pk| has_key(&keys, pk))
                {
                    continue;
                }
                // One weekly key per bond and week: a registration already on chain, by another
                // installation of these keys, closes the week for this one.
                if self.weekly_taken.contains(&(hb.index, w.week)) {
                    continue;
                }
                if !rpc.call("getvote", json!({"vote_nullifier": hex::encode(registration_nullifier(hb, &self.chain, w.context.epoch, &term)?)}))?.is_null() {
                    self.weekly_taken.insert((hb.index, w.week));
                    rep.messages.push(format!("bond #{} {term}: a weekly key of this bond is already registered (from another computer?); this one votes with per-period keys", hb.index));
                    continue;
                }
                if self.pairing.is_some() && theirs.is_none() {
                    if !last_day || w.current {
                        continue;
                    }
                    rep.messages.push(format!("bond #{} {term}: no key from the paired voter; registering this wallet's own", hb.index));
                }
                let window = (w.first.max(next), w.last);
                if threaded {
                    if let Err(e) = self.start_registration(info, hb.index, term, w.first_period, window) {
                        rep.messages.push(format!("bond #{} {term}: {e}", hb.index));
                    }
                    return Ok(());
                }
                if let Err(e) = self.register(info, &w.context, hb, vb, (term, w.first_period), window, rpc, cancel) {
                    rep.messages.push(format!("bond #{} {term}: {e}", hb.index));
                }
            }
        }
        let Some(ctx) = info.context.clone() else {
            return Ok(());
        };
        let periods: Vec<(u64, u64, u64)> = fin
            .get("registration")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|r| Some((r.get("period")?.as_u64()?, r.get("first_height")?.as_u64()?, r.get("deadline_height")?.as_u64()?)))
            .filter(|(q, first, deadline)| *deadline >= next && [q, first, deadline].iter().all(|n| **n <= crate::stake::MAX_HEIGHT))
            .filter(|(q, _, deadline)| in_reach(KeyTerm::Period(*q), *deadline))
            .take(MAX_OPEN_PERIODS)
            .collect();
        let mut noticed = std::collections::BTreeSet::new();
        for (q, first, deadline) in periods {
            let keys = rpc.call("getvotekeys", json!({"period": q}))?;
            let week = keys.get("week").and_then(Value::as_u64);
            // The weekly and the per-period tallies never add up: while the week's weekly keys
            // (with this wallet's own still queued) are short of a quorum alone, a bond with a
            // weekly key registers per period too. A weekly key registered in its own week
            // votes from the next epoch, so a queued one covers no period of this epoch.
            let later = q / info.vote_periods.max(1) > info.epoch;
            let queued: u64 = match (week, self.votes.as_ref().and_then(|d| d.queue())) {
                (Some(w), Some(qu)) if later => active.iter().filter(|hb| qu.contains_week(hb.index, w)).map(|hb| hb.denomination).sum(),
                _ => 0,
            };
            let weekly_quorum = weekly_quorum(&fin, &keys, queued);
            for (hb, vb) in active.iter().zip(voters) {
                if self.has_failed(hb.index, KeyTerm::Period(q)) {
                    continue;
                }
                let duty = self.votes.as_ref().expect("checked");
                if duty.queue().is_some_and(|qu| qu.contains(hb.index, q)) || has_key(&keys, &duty.session_public_key(vb, q)) {
                    continue;
                }
                // A week with weekly keys needs per-period keys only when its weekly key is
                // missing, was ejected for a double or surround vote, or the weekly keys of the
                // week fall short of a quorum.
                if let Some(w) = week {
                    let weekly = [Some(duty.term_public_key(vb, KeyTerm::Week(w))), self.pairing.as_ref().and_then(|p| p.key(w, hb.index))];
                    let ejected = weekly.iter().flatten().any(|pk| key_ejected(&keys, pk));
                    if ejected {
                        if noticed.insert(hb.index) {
                            rep.messages.push(format!("bond #{}: its weekly key for week {w} was ejected; it votes with per-period keys until the week ends, and with a new weekly key from week {}", hb.index, w + 1));
                        }
                    } else if weekly_quorum && ((later && duty.queue().is_some_and(|qu| qu.contains_week(hb.index, w))) || weekly.iter().flatten().any(|pk| has_key(&keys, pk))) {
                        continue;
                    }
                }
                let window = (first.max(next), deadline);
                if threaded {
                    if let Err(e) = self.start_registration(info, hb.index, KeyTerm::Period(q), q, window) {
                        rep.messages.push(format!("bond #{} key period {q}: {e}", hb.index));
                    }
                    return Ok(());
                }
                if let Err(e) = self.register(info, &ctx, hb, vb, (KeyTerm::Period(q), q), window, rpc, cancel) {
                    rep.messages.push(format!("bond #{} key period {q}: {e}", hb.index));
                }
            }
        }
        Ok(())
    }

    /// Whether the registration of `bond` for `term` failed a moment ago.
    fn has_failed(&self, bond: u32, term: KeyTerm) -> bool {
        self.failed.iter().any(|(r, _)| *r == (bond, term))
    }

    /// Start the worker thread for the registration of bond `bond` for `term` (first key period `q`).
    fn start_registration(&mut self, info: &StakingInfo, bond: u32, term: KeyTerm, q: u64, window: (u64, u64)) -> Result<(), WalletError> {
        let prove: RegistrationProve = match &self.registration_prove {
            Some(p) => p.clone(),
            None => {
                crate::stake_prover::require_prover(info, self.prover.as_ref())?;
                let (info, prover) = (info.clone(), self.prover.clone());
                Arc::new(move |transport: &[u8], duty: &[u8; 32], cancel: &AtomicBool| {
                    crate::stake_prover::stake_proof_suite(&info, prover.as_ref(), crate::stake_prover::StakeProgram::Stake, transport, Some(duty), &mut |_| {}, cancel)
                })
            }
        };
        let slot = self.prover.as_ref().map(|p| p.slot.clone()).unwrap_or_default();
        let duty = term.duty_id();
        let (tx, from_worker) = mpsc::channel();
        let (to_worker, work) = mpsc::channel::<Zeroizing<Vec<u8>>>();
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        std::thread::Builder::new()
            .name("z0-registration-prover".into())
            .spawn(move || {
                let guard = match slot.acquire(&mut || {}) {
                    Ok(g) => g,
                    Err(e) => {
                        let _ = tx.send(WorkerMsg::Proved(Err(e)));
                        return;
                    }
                };
                if tx.send(WorkerMsg::SlotHeld).is_err() {
                    return;
                }
                // the daemon dropped the job (cancelled, deadline passed): release the slot
                let Ok(transport) = work.recv() else { return };
                let r = prove(&transport, &duty, &stop);
                drop(transport);
                drop(guard);
                let _ = tx.send(WorkerMsg::Proved(r));
            })
            .map_err(|e| WalletError::Format(format!("registration prover thread: {e}")))?;
        self.registration = Some(RegistrationJob { bond, term, period: q, window, to_worker: Some(to_worker), statement: None, from_worker, cancel });
        Ok(())
    }

    /// Hand the witness to the worker once it holds the slot, and queue the proven
    /// registration. Never blocks.
    fn poll_registration(&mut self, rpc: &mut dyn NodeRpc, height: u64, active: &[&HotBond], voters: &[VoterBond], rep: &mut StepReport) -> Result<(), WalletError> {
        loop {
            let Some(job) = self.registration.as_mut() else { return Ok(()) };
            let (bond, term, q, window) = (job.bond, job.term, job.period, job.window);
            let msg = match job.from_worker.try_recv() {
                Ok(m) => m,
                Err(TryRecvError::Empty) => return Ok(()),
                Err(TryRecvError::Disconnected) => {
                    self.registration = None;
                    rep.messages.push(format!("bond #{bond} {term}: the registration prover stopped"));
                    return Ok(());
                }
            };
            match msg {
                WorkerMsg::SlotHeld => match self.registration_work(rpc, active, voters, bond, term, window) {
                    Ok((statement, transport)) => {
                        let job = self.registration.as_mut().expect("in flight");
                        job.statement = Some(statement);
                        let sent = job.to_worker.take().is_some_and(|tx| tx.send(transport).is_ok());
                        if !sent {
                            self.registration = None;
                        }
                    }
                    Err(e) => {
                        // dropping the job releases the slot
                        self.registration = None;
                        self.failed.push(((bond, term), height));
                        rep.messages.push(format!("bond #{bond} {term}: {e}"));
                    }
                },
                WorkerMsg::Proved(r) => {
                    let job = self.registration.take().expect("in flight");
                    let statement = job.statement.clone();
                    let release = self.release_in(window);
                    let queued = r.and_then(|(proof, suite)| {
                        let statement = statement.ok_or_else(|| WalletError::Format("registration proven without a witness".into()))?;
                        let queue = self.votes.as_mut().and_then(|d| d.queue_mut()).ok_or_else(|| WalletError::Format("no registration queue".into()))?;
                        queue.push_term(bond, term, q, &statement, &proof, suite, window, release)
                    });
                    if let Err(e) = queued {
                        self.failed.push(((bond, term), height));
                        rep.messages.push(format!("bond #{bond} {term}: {e}"));
                    }
                }
            }
        }
    }

    /// The registration witness, built now that the worker holds the slot, from the node's
    /// current attestation context.
    fn registration_work(&mut self, rpc: &mut dyn NodeRpc, active: &[&HotBond], voters: &[VoterBond], bond: u32, term: KeyTerm, window: (u64, u64)) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), WalletError> {
        let now = staking_info(rpc)?;
        if now.height + 1 > window.1 {
            return Err(WalletError::Format(format!("{term}: its registration deadline (height {}) passed while waiting for the prover slot", window.1)));
        }
        let closed = || WalletError::Format("the attestation window closed while waiting for the prover slot; retried at the next step".into());
        let ctx = match term {
            KeyTerm::Period(_) => now.context.ok_or_else(closed)?,
            KeyTerm::Week(w) => weekly_windows(&rpc.call("getfinality", json!({}))?)?.into_iter().find(|x| x.week == w).map(|x| x.context).ok_or_else(closed)?,
        };
        let (hb, vb) = active.iter().zip(voters).find(|(hb, _)| hb.index == bond).ok_or_else(|| WalletError::Format("the bond is no longer active".into()))?;
        let (statement, transport) = self.registration_witness(rpc, &ctx, hb, vb, term)?;
        Ok((statement.canonical_bytes().map_err(|e| WalletError::Format(format!("{e}")))?, transport))
    }

    /// Build, reserve and sign the registration of `hb` for `term` in `ctx`.
    fn registration_witness(&mut self, rpc: &mut dyn NodeRpc, ctx: &TransportAttestationContext, hb: &HotBond, vb: &VoterBond, term: KeyTerm) -> Result<(AttestationStatement, Zeroizing<Vec<u8>>), WalletError> {
        let duty = term.duty_id();
        let stake_bytes: [u8; 32] = hex::decode(&hb.stake_secret).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| WalletError::Format("keystore stake secret".into()))?;
        let secret = StakeSecret::from_backup(Zeroizing::new(stake_bytes)).map_err(|e| WalletError::Format(format!("{e}")))?;
        let (n, seed, public_key) = match term {
            KeyTerm::Period(q) => (q, self.votes.as_ref().expect("checked").term_seed(vb, term), None),
            KeyTerm::Week(w) => match self.pairing.as_ref().and_then(|p| p.key(w, hb.index)) {
                // The voter's key: the claim's serial and blinding come from the bond's secret.
                Some(pk) => (w, derived32(&[SESSION_DOMAIN, b"voter-registration", stake_bytes.as_slice(), &Sha3_256::digest(&pk), &w.to_be_bytes()]), Some(pk)),
                None => (w, self.votes.as_ref().expect("checked").term_seed(vb, term), None),
            },
        };
        self.build_for(rpc, ctx, hb, &secret, &duty, Some((n, seed, public_key)), false, None)
    }

    /// Ask the paired voter for the week's public keys of the bonds it has none for yet.
    fn fetch_voter_keys(&mut self, week: u64, active: &[&HotBond], rep: &mut StepReport) -> Result<(), WalletError> {
        self.pairing = crate::voter::Pairing::load(&self.wallet_path, &self.key)?;
        let Some(p) = self.pairing.as_mut() else { return Ok(()) };
        let voter = p.voter()?;
        let missing: Vec<(u32, [u8; 32])> = active
            .iter()
            .filter(|hb| p.key(week, hb.index).is_none())
            .map(|hb| {
                let k: [u8; 32] = hex::decode(&hb.stake_secret).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| WalletError::Format("keystore stake secret".into()))?;
                Ok((hb.index, crate::voter::bond_ref(&k, &voter)))
            })
            .collect::<Result<_, WalletError>>()?;
        if missing.is_empty() {
            return Ok(());
        }
        let mut changed = false;
        for chunk in missing.chunks(crate::voter::MAX_BONDS_PER_REQUEST) {
            let refs: Vec<[u8; 32]> = chunk.iter().map(|(_, r)| *r).collect();
            let req = p.request(&self.chain, week, &refs)?;
            match crate::voter::fetch(&p.address, &req.request).and_then(|a| req.open(&self.chain, &voter, &a)) {
                Ok(keys) => {
                    for ((index, _), (_, pk)) in chunk.iter().zip(keys) {
                        p.set_key(week, *index, &pk);
                    }
                    changed = true;
                }
                Err(e) => {
                    rep.messages.push(format!("voter at {}: {e}", p.address));
                    break;
                }
            }
        }
        if changed {
            // `week` may be next week, and late claims reach a week back from this one.
            p.prune(week.saturating_sub(3));
            p.save(&self.wallet_path, &self.key)?;
        }
        Ok(())
    }

    /// Build, reserve, sign and prove the registration of `hb` for `term` (first key period `q`)
    /// inline, and queue it for release at a random height in `window`.
    #[allow(clippy::too_many_arguments)]
    fn register(
        &mut self,
        info: &StakingInfo,
        ctx: &TransportAttestationContext,
        hb: &HotBond,
        vb: &VoterBond,
        (term, q): (KeyTerm, u64),
        window: (u64, u64),
        rpc: &mut dyn NodeRpc,
        cancel: &AtomicBool,
    ) -> Result<(), WalletError> {
        let duty = term.duty_id();
        crate::stake_prover::require_prover(info, self.prover.as_ref())?;
        let slot = self.take_slot(rpc, ctx)?;
        if slot.is_held() && block_count(rpc)? + 1 > window.1 {
            return Err(WalletError::Format(format!("{term}: its registration deadline (height {}) passed while waiting for the prover slot", window.1)));
        }
        let (statement, transport) = self.registration_witness(rpc, ctx, hb, vb, term)?;
        // the registration's duty is not in the transport: an sa2 prover needs it explicitly
        let (proof, suite) =
            crate::stake_prover::stake_proof_suite(info, self.prover.as_ref(), crate::stake_prover::StakeProgram::Stake, &transport, Some(&duty), &mut |_| {}, cancel)?;
        drop(slot);
        drop(transport);
        let bytes = statement.canonical_bytes().map_err(|e| WalletError::Format(format!("{e}")))?;
        let release = self.release_in(window);
        let queue = self.votes.as_mut().and_then(|d| d.queue_mut()).ok_or_else(|| WalletError::Format("no registration queue".into()))?;
        queue.push_term(hb.index, term, q, &bytes, &proof, suite, window, release)
    }

    /// A release height drawn by the daemon number source, uniform over `window`.
    fn release_in(&self, window: (u64, u64)) -> u64 {
        let (lo, hi) = window;
        let span = hi.saturating_sub(lo);
        lo.saturating_add((((self.rand)() * span.saturating_add(1) as f64) as u64).min(span))
    }

    /// Attest `hb` for the next block's epoch if due. Returns whether the log changed.
    fn attest_bond(&mut self, rpc: &mut dyn NodeRpc, info: &StakingInfo, hb: &HotBond, duty: &[u8; 32], rep: &mut StepReport, cancel: &AtomicBool) -> Result<bool, WalletError> {
        let epoch = info.epoch;
        let stake_bytes: [u8; 32] = hex::decode(&hb.stake_secret).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| WalletError::Format("keystore stake secret".into()))?;
        let secret = StakeSecret::from_backup(Zeroizing::new(stake_bytes)).map_err(|e| WalletError::Format(format!("{e}")))?;
        let vote_nullifier = secret.vote_nullifier(&self.chain, epoch, duty);
        let commitment = hex64(&hb.commitment, "bond commitment")?;
        let key = ReservationKey { chain_id: self.chain, duty_id: *duty, epoch, bond_commitment: commitment };

        // Already on the best chain?
        let vote = rpc.call("getvote", json!({"vote_nullifier": hex::encode(vote_nullifier)}))?;
        if !vote.is_null() {
            // Never reserved in this journal, and past its restore barrier: these keys run on
            // another computer too.
            if self.signer.history().reservation(&key).is_none() && self.barrier().is_none_or(|b| epoch > b) && self.elsewhere.get(&hb.index) != Some(&epoch) {
                self.elsewhere.insert(hb.index, epoch);
                rep.messages.push(format!("bond #{} epoch {epoch}: {ATTESTED_ELSEWHERE}", hb.index));
            } else if self.signer.history().reservation(&key).is_none() && self.barrier().is_some_and(|b| epoch <= b) && self.log.last(hb.index, epoch).is_none_or(|e| e.status != "included") {
                rep.messages.push(format!("bond #{} epoch {epoch}: {ATTESTED_BEFORE_RESTORE}", hb.index));
            }
            if self.log.last(hb.index, epoch).is_none_or(|e| e.status != "included") {
                self.log.push(AttestEvent {
                    epoch,
                    bond: hb.index,
                    status: "included".into(),
                    checkpoint: vote.get("checkpoint_id").and_then(Value::as_str).map(|s| s[..32.min(s.len())].to_string()).unwrap_or_default(),
                    claim_amount: vote.get("claim_amount").and_then(Value::as_u64).unwrap_or(0),
                    claim_commitment: vote.get("claim_commitment").and_then(Value::as_str).unwrap_or_default().to_string(),
                    height: vote.get("height").and_then(Value::as_u64).unwrap_or(0),
                    detail: String::new(),
                });
                return Ok(true);
            }
            return Ok(false);
        }
        let Some(ctx) = info.context.clone() else { return Ok(false) };

        // The journal already holds a DIFFERENT checkpoint for this epoch: never sign again.
        if let Some(r) = self.signer.history().reservation(&key) {
            if r.checkpoint_id() != ctx.checkpoint_id {
                if self.log.last(hb.index, epoch).is_none_or(|e| e.status != "refused") {
                    self.event(hb, epoch, "refused", &ctx.checkpoint_id, info.height, "another checkpoint was already signed for this epoch (reorg): signing this one would equivocate and forfeit the bond");
                    rep.messages.push(format!("bond #{} epoch {epoch}: refused to sign a conflicting checkpoint", hb.index));
                    return Ok(true);
                }
                return Ok(false);
            }
        }
        // At or below the restore barrier with no vote on chain: the epoch is left alone where
        // a double vote forfeits the bond, and with a third-party node, which could hide the
        // vote; else it is signed in the last quarter of the window, after another copy's vote
        // would have landed.
        let restore_check = self.barrier().is_some_and(|b| epoch <= b) && self.signer.history().reservation(&key).is_none();
        if restore_check && (self.bond_forfeit || rpc.third_party()) {
            rep.skipped.push((hb.index, epoch));
            if self.log.last(hb.index, epoch).is_none_or(|e| e.status != "barrier") {
                self.event(hb, epoch, "barrier", &ctx.checkpoint_id, info.height, "epoch at or below the restore barrier: skipped (these keys may have signed it elsewhere)");
                return Ok(true);
            }
            return Ok(false);
        }

        // Random target inside the window (drawn once per bond and epoch).
        let (first, last) = (info.window_first, info.window_last);
        let width = last - first;
        let span = (width as f64 * self.cfg.window_fraction.clamp(0.0, 1.0)) as u64;
        let (low, span) = if restore_check {
            (first + width - width / 4, width / 4)
        } else if self.elsewhere.get(&hb.index).is_some_and(|e| e + ELSEWHERE_EPOCHS >= epoch) {
            (first + span, width - span)
        } else {
            (first, span)
        };
        let r = self.rand;
        let target = *self.targets.entry((hb.index, epoch)).or_insert_with(|| low + ((r() * (span + 1) as f64) as u64).min(span));
        self.targets.retain(|(_, e), _| *e >= epoch);
        let next = info.height + 1;
        if next < target {
            rep.waiting.push((hb.index, target));
            return Ok(false);
        }
        if let Some(e) = self.log.last(hb.index, epoch) {
            if e.status == "submitted" && e.checkpoint == hex::encode(&ctx.checkpoint_id[..16]) && info.height < e.height + self.cfg.resubmit_after_blocks {
                return Ok(false);
            }
        }
        // A refused claim is proved again only after a while: the node's answer rarely changes.
        if self.refused.get(&(hb.index, epoch)).is_some_and(|h| info.height < h + self.cfg.resubmit_after_blocks) {
            return Ok(false);
        }

        if restore_check && !rpc.call("getvote", json!({"vote_nullifier": hex::encode(vote_nullifier)}))?.is_null() {
            // Landed meanwhile: an earlier copy of these keys attested this epoch.
            rep.messages.push(format!("bond #{} epoch {epoch}: {ATTESTED_BEFORE_RESTORE}", hb.index));
            return Ok(false);
        }

        // From the upgrade a claim is paid for the key periods the bond's voting key voted in
        // the epoch before: without one counted vote there is nothing to claim and no proof.
        // The node is asked again from time to time while the claim window is open.
        let binding = if info.duty_weighted(epoch) {
            if self.unpaid.get(&(hb.index, epoch)).is_some_and(|h| info.height < h + self.cfg.resubmit_after_blocks) {
                return Ok(false);
            }
            // The journal holds the statement of the saved binding: only that one is signed again.
            // Before it does, the count may still change with the chain and is asked anew.
            let reserved = self.signer.history().reservation(&key).is_some();
            let saved = if reserved { self.saved_binding(hb.index, epoch, &ctx.checkpoint_id) } else { None };
            let found = match saved {
                Some(b) => Some(b),
                None => {
                    let b = self.claim_binding(rpc, info, hb, epoch, &vote_nullifier)?;
                    if let Some(b) = &b {
                        self.save_binding(hb.index, epoch, &ctx.checkpoint_id, b)?;
                    }
                    b
                }
            };
            match found {
                Some(b) => Some(b),
                None => {
                    self.unpaid.retain(|(_, e), _| *e + BINDING_EPOCHS >= epoch);
                    self.unpaid.insert((hb.index, epoch), info.height);
                    if self.log.last(hb.index, epoch).is_some_and(|e| e.status == "unpaid") {
                        return Ok(false);
                    }
                    self.event(hb, epoch, "unpaid", &ctx.checkpoint_id, info.height, format!("no counted finality vote of this bond's keys in epoch {}: nothing to claim", epoch - 1));
                    rep.messages.push(format!("bond #{} epoch {epoch}: its keys cast no finality vote in epoch {}, so there is no reward to claim", hb.index, epoch - 1));
                    return Ok(true);
                }
            }
        } else {
            None
        };

        // Build, reserve (fsync), sign, check, submit.
        crate::stake_prover::require_prover(info, self.prover.as_ref())?;
        let slot = self.take_slot(rpc, &ctx)?;
        let (statement, transport) = self.build(rpc, &ctx, hb, &secret, duty, restore_check, binding.as_ref())?;
        // OpenVM node: prove the stake guest over the transport (minutes); dev-native: the transport.
        let (proof, suite) =
            crate::stake_prover::stake_proof_suite(info, self.prover.as_ref(), crate::stake_prover::StakeProgram::Stake, &transport, Some(duty), &mut |_| {}, cancel)?;
        drop(slot);
        drop(transport);
        let request = json!({"statement_hex": hex::encode(statement.canonical_bytes().map_err(|e| WalletError::Format(format!("{e}")))?), "proof_hex": hex::encode(&proof)});
        let r = rpc.request("submitattestation", crate::stake::with_suite(request, suite));
        let claim = statement.claim.amount.atomic();
        let claim_commitment = hex::encode(statement.claim_commitment().map_err(|e| WalletError::Format(format!("{e}")))?);
        match r {
            Ok(_) => {}
            // Already pooled (our own earlier submission) or mined meanwhile: fine.
            Err(CallFailure::Answer(WalletError::Node(m))) if m.contains("already pending") || m.contains("conflicts") || m.contains("VoteNullifierUsed") => {}
            Err(CallFailure::Answer(e)) => {
                self.refused.retain(|(_, e), _| *e + BINDING_EPOCHS >= epoch);
                self.refused.insert((hb.index, epoch), info.height);
                return Err(e);
            }
            Err(f) => return Err(f.into_error()),
        }
        self.log.push(AttestEvent {
            epoch,
            bond: hb.index,
            status: "submitted".into(),
            checkpoint: hex::encode(&ctx.checkpoint_id[..16]),
            claim_amount: claim,
            claim_commitment,
            height: info.height,
            detail: String::new(),
        });
        rep.submitted.push((hb.index, epoch, claim));
        Ok(true)
    }

    /// The finality voting key that backs `hb`'s claim for `epoch`: the bond's key with the
    /// most counted votes in the epoch before (the paired voter's weekly key, this
    /// installation's weekly key, then its per-period keys), with that key's signature over
    /// the claim's binding message. `None` when none of them voted: the claim would be zero.
    fn claim_binding(&mut self, rpc: &mut dyn NodeRpc, info: &StakingInfo, hb: &HotBond, epoch: u64, vote_nullifier: &Digest64) -> Result<Option<ClaimBinding>, WalletError> {
        let prev = epoch.checked_sub(1).ok_or_else(|| WalletError::Format("no claim in epoch 0".into()))?;
        let week = prev / WEEK_EPOCHS;
        let periods = info.vote_periods.max(1);
        let vb = voter_bond(hb)?;
        let mut keys: Vec<(Vec<u8>, Option<KeyTerm>)> = vec![];
        if let Some(pk) = self.pairing.as_ref().and_then(|p| p.key(week, hb.index)) {
            keys.push((pk, None));
        }
        if let Some(duty) = self.votes.as_ref() {
            keys.push((duty.term_public_key(&vb, KeyTerm::Week(week)), Some(KeyTerm::Week(week))));
        }
        // the weekly keys first; per-period keys only when neither of those voted
        let mut best: Option<(Digest64, u64, Option<KeyTerm>)> = None;
        for (pk, term) in keys {
            let kid = key_id(&pk);
            let voted = voted_periods(rpc, prev, &kid, periods, hb.denomination)?;
            if voted > best.as_ref().map_or(0, |b| b.1) {
                best = Some((kid, voted, term));
            }
        }
        if best.is_none() {
            if let Some(duty) = self.votes.as_ref() {
                for q in prev * periods..(prev + 1) * periods {
                    let kid = key_id(&duty.term_public_key(&vb, KeyTerm::Period(q)));
                    let voted = voted_periods(rpc, prev, &kid, periods, hb.denomination)?;
                    if voted > best.as_ref().map_or(0, |b| b.1) {
                        best = Some((kid, voted, Some(KeyTerm::Period(q))));
                    }
                }
            }
        }
        let Some((kid, voted, term)) = best else { return Ok(None) };
        let message = voter_binding_message(&self.chain, epoch, vote_nullifier, &kid);
        let signature = match term {
            Some(t) => self.votes.as_ref().expect("checked").sign_binding(&vb, t, &message)?,
            None => {
                let p = self.pairing.as_ref().expect("checked");
                let voter = p.voter()?;
                let k: [u8; 32] = hex::decode(&hb.stake_secret).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| WalletError::Format("keystore stake secret".into()))?;
                let a = crate::voter::fetch_signature(&p.address, &p.sign_request(&self.chain, week, crate::voter::bond_ref(&k, &voter), &message))?;
                if a.key_id != hex::encode(kid) {
                    return Err(WalletError::Refused("the voter signed with another key".into()));
                }
                hex::decode(&a.signature).map_err(|_| WalletError::Format("voter: signature".into()))?
            }
        };
        Ok(Some(ClaimBinding { key_id: kid, signature, voted, periods }))
    }

    /// The attestation statement and its signed transport for `hb` in `ctx`; `restored` for an
    /// epoch at or below the journal's restore barrier that the restore check cleared;
    /// `binding` the voting key a duty-weighted claim names.
    fn build(&mut self, rpc: &mut dyn NodeRpc, ctx: &TransportAttestationContext, hb: &HotBond, secret: &StakeSecret, duty: &[u8; 32], restored: bool, binding: Option<&ClaimBinding>) -> Result<(AttestationStatement, Zeroizing<Vec<u8>>), WalletError> {
        self.build_for(rpc, ctx, hb, secret, duty, None, restored, binding)
    }

    /// As `build`; with `registration = (q, seed, public key)` a session-key registration: the
    /// seed's session key (or the given public key) and a throwaway claim (capability, serial,
    /// blinding derived from the seed per period).
    fn build_for(
        &mut self,
        rpc: &mut dyn NodeRpc,
        ctx: &TransportAttestationContext,
        hb: &HotBond,
        secret: &StakeSecret,
        duty: &[u8; 32],
        registration: Option<(u64, Zeroizing<[u8; 32]>, Option<Vec<u8>>)>,
        restored: bool,
        binding: Option<&ClaimBinding>,
    ) -> Result<(AttestationStatement, Zeroizing<Vec<u8>>), WalletError> {
        let chain = self.chain;
        let epoch = ctx.epoch;
        let bad = |m: &str| WalletError::Format(m.to_string());
        // A registration that names its bond: checkpoint id = the end tag, ended root pinned to it.
        let named = registration.is_some() && self.bond_forfeit;
        let mut ctx = ctx.clone();
        if named {
            ctx.checkpoint_id = hot_end_tag(hb, &chain)?;
        }
        let ctx = &ctx;
        let opening = Zeroizing::new(hex::decode(&hb.opening).map_err(|_| bad("keystore bond opening"))?);
        let commitment = hex64(&hb.commitment, "bond commitment")?;
        let seed_bytes: [u8; 32] = hex::decode(&hb.voting_seed).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| bad("keystore voting seed"))?;
        let voting_seed = Zeroizing::new(seed_bytes);
        let voting = AuthorizationKey::from_backup_seed(voting_seed.clone()).map_err(|e| WalletError::Keys(format!("{e:?}")))?;
        let claim_capability = match &registration {
            None => hex::decode(hb.claim_capabilities.get(usize::try_from(epoch - hb.activation_epoch).unwrap_or(usize::MAX)).ok_or_else(|| {
                bad("keystore: no claim key for this epoch (an open-ended bond's claim keys run ahead a fixed number of epochs: unlock the wallet to extend them)")
            })?)
            .map_err(|_| bad("keystore claim capability"))?,
            Some((q, seed, _)) => throwaway_capability(&chain, seed, *q)?,
        };
        // Stake statement v3: the bond's end tag is not in the epoch's ended set.
        let ended = match self.ended_for(rpc, epoch)? {
            None => None,
            Some((root, set)) => {
                let tag = hot_end_tag(hb, &chain)?;
                let witness = set.witness(&chain, &tag).ok_or_else(|| bad("the bond was unstaked (its end tag is in the ended set): it no longer attests"))?;
                if named {
                    let pinned = z0_stake::pinned_ended_root(&chain, &tag).zip(z0_stake::pinned_ended_witness(&chain, &tag));
                    Some(pinned.ok_or_else(|| bad("the bond's end tag cannot be pinned"))?)
                } else {
                    Some((root, witness))
                }
            }
        };
        if named && ended.is_none() {
            return Err(bad("registrations that name their bond need open-ended bonds"));
        }

        // Membership under the epoch's snapshot anchor (the note root after block E*L).
        let np = self.bond_path(rpc, hb, snapshot_height(epoch, self.epoch_blocks))?;
        let leaf = np.get("leaf_index").and_then(Value::as_u64).ok_or_else(|| bad("note path"))?;
        let siblings = rsiblings(&np)?;
        let _ = rfield(&np, "siblings")?;
        let path = MerklePath::new(leaf, siblings.clone()).map_err(|e| WalletError::Format(format!("note path: {e:?}")))?;
        if path.root(&chain, &commitment) != ctx.snapshot_anchor {
            return Err(bad("the bond's path does not lead to the epoch's snapshot anchor"));
        }

        // Deterministic per (bond secrets, epoch, checkpoint): one message per checkpoint.
        let k = secret.export_backup();
        let e = epoch.to_be_bytes();
        let (session_seed, serial, blinding) = match &registration {
            None => (
                derived32(&[SESSION_DOMAIN, b"session", k.as_slice(), voting_seed.as_slice(), &e, &ctx.checkpoint_id]),
                *derived32(&[SESSION_DOMAIN, b"claim-serial", k.as_slice(), voting_seed.as_slice(), &e, &ctx.checkpoint_id]),
                *derived32(&[SESSION_DOMAIN, b"claim-blinding", k.as_slice(), voting_seed.as_slice(), &e, &ctx.checkpoint_id]),
            ),
            Some((q, seed, _)) => {
                let qb = q.to_be_bytes();
                (
                    seed.clone(),
                    *derived32(&[SESSION_DOMAIN, b"registration-serial", seed.as_slice(), &qb, &ctx.checkpoint_id]),
                    *derived32(&[SESSION_DOMAIN, b"registration-blinding", seed.as_slice(), &qb, &ctx.checkpoint_id]),
                )
            }
        };
        let session_public_key = match registration.as_ref().and_then(|r| r.2.clone()) {
            Some(pk) => pk,
            None => AuthorizationKey::from_backup_seed(session_seed).map_err(|e| WalletError::Keys(format!("{e:?}")))?.public_key(),
        };
        let amount = match binding {
            Some(b) => claim_share(Amount::from_atomic(hb.denomination), ctx.reward_budget, ctx.eligible_weight, b.voted, b.periods),
            None => claim_amount(Amount::from_atomic(hb.denomination), ctx.reward_budget, ctx.eligible_weight),
        }
        .map_err(|e| WalletError::Format(format!("claim: {e}")))?;
        let statement = AttestationStatement {
            ended_root: ended.as_ref().map(|(root, _)| *root),
            chain_id: chain,
            protocol_version: ctx.protocol_version,
            validation_tag: ctx.validation_tag,
            snapshot_anchor: ctx.snapshot_anchor,
            epoch,
            duty_id: *duty,
            checkpoint_id: ctx.checkpoint_id,
            denomination: Amount::from_atomic(hb.denomination),
            reward_budget: ctx.reward_budget,
            eligible_weight: ctx.eligible_weight,
            vote_nullifier: secret.vote_nullifier(&chain, epoch, duty),
            equivocation_tag: secret.equivocation_tag(&chain, epoch, duty, &ctx.checkpoint_id),
            session_public_key,
            claim: ClaimOpening { capability: claim_capability, amount, serial, blinding },
            voter: binding.map(|b| VoterBinding { key_id: b.key_id, signature: b.signature.clone() }),
        };
        let note = || BondNote::from_private_bytes(&opening).map_err(|e| WalletError::Format(format!("keystore bond opening: {e}")));
        let bond = note()?;
        if bond.commitment() != commitment {
            return Err(bad("keystore bond opening does not match its commitment"));
        }
        let witness = AttestationWitness {
            ended: ended.as_ref().map(|(_, w)| w.duplicate()),
            bond,
            stake_secret: StakeSecret::from_backup(secret.export_backup()).map_err(|e| WalletError::Format(format!("{e}")))?,
            membership: path,
            voting_public_key: voting.public_key(),
            authorization: Vec::new(),
        };
        let used = std::collections::BTreeSet::new();
        let context = AttestationContext {
            chain_id: ctx.chain_id,
            protocol_version: ctx.protocol_version,
            validation_tag: ctx.validation_tag,
            snapshot_anchor: ctx.snapshot_anchor,
            epoch,
            checkpoint_id: ctx.checkpoint_id,
            reward_budget: ctx.reward_budget,
            eligible_weight: ctx.eligible_weight,
            duty_id: *duty,
            used_vote_nullifiers: &used,
        };
        // Reserve (fsynced) -> sign -> full native check, all inside the coordinator.
        let reserved = if restored {
            self.signer.reserve_with_key_after_restore(&voting, statement, witness, &context)
        } else {
            self.signer.reserve_with_key(&voting, statement, witness, &context)
        };
        let authorized = reserved
            .and_then(|r| r.persist_anchor())
            .and_then(|p| p.sign())
            .map_err(signing_err)?;
        let witness = AttestationWitness {
            ended: ended.map(|(_, w)| w),
            bond: note()?,
            stake_secret: StakeSecret::from_backup(secret.export_backup()).map_err(|e| WalletError::Format(format!("{e}")))?,
            membership: MerklePath::new(leaf, siblings).map_err(|e| WalletError::Format(format!("note path: {e:?}")))?,
            voting_public_key: voting.public_key(),
            authorization: authorized.authorization,
        };
        let transport = encode_private_transport_attestation(&authorized.statement, ctx, &witness).map_err(|e| WalletError::Format(format!("attestation transport: {e:?}")))?;
        let input = decode_transport_attestation_input(&transport).map_err(|e| WalletError::Format(format!("{e:?}")))?;
        check_transport_attestation_for_duty(&input, ctx, duty).map_err(|e| WalletError::Format(format!("the attestation does not pass the relation locally: {e:?}")))?;
        Ok((authorized.statement, transport))
    }

    /// Step until `stop` is set, calling `on_step` after each step (errors included).
    pub fn run(&mut self, rpc: &mut dyn NodeRpc, stop: &AtomicBool, mut on_step: impl FnMut(&Result<StepReport, WalletError>)) {
        while !stop.load(Ordering::Relaxed) {
            let r = self.step_until(rpc, stop);
            on_step(&r);
            let mut slept = Duration::ZERO;
            while slept < self.cfg.poll && !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(200));
                slept += Duration::from_millis(200);
            }
        }
    }
}

/// The voting duty's view of a keystore bond (voting seed and stake secret only).
/// A node whose tip is younger than this many blocks counts as synced: its epoch is the restore
/// barrier.
pub const SYNCED_TIP_AGE_BLOCKS: u64 = 30;

/// Restore barrier from the node's view: `node_epoch` (the next block's), raised by one when a
/// tip `tip_age_blocks` old suggests the network is already in a later epoch (never more: the
/// node may be on a slow chain, and a too-high barrier only costs this daemon epochs).
pub fn barrier_from_tip(node_epoch: u64, height: u64, tip_age_blocks: u64, epoch_blocks: u64) -> u64 {
    let behind = if tip_age_blocks < SYNCED_TIP_AGE_BLOCKS { 0 } else { tip_age_blocks };
    let estimated = (height + 1 + behind) / epoch_blocks.max(1);
    node_epoch.max(estimated.min(node_epoch + 1))
}

/// The barrier of the FIRST journal of an installation: `barrier`, lowered to just below the
/// earliest activation when every bond of the keystore was created by `stake` here (fresh keys:
/// nothing else can have signed with them). A keystore with any recovered or rebuilt bond keeps
/// `barrier` (the restore rule).
pub fn first_journal_barrier(ks: &crate::stake::Keystore, barrier: u64) -> u64 {
    if ks.bonds.is_empty() || !ks.bonds.iter().all(|b| b.created_here) {
        return barrier;
    }
    let first = ks.bonds.iter().map(|b| b.activation_epoch).min().unwrap_or(0);
    barrier.min(first.saturating_sub(1))
}

/// What a third-party node is held to, for a wallet that knows the network's rules and has
/// `checked` the chain up to a height. `None` for the wallet's own node.
fn node_limit(rpc: &mut dyn NodeRpc, checked: Option<(u64, Instant)>) -> Option<NodeLimit> {
    if !rpc.third_party() {
        return None;
    }
    let (height, at) = checked?;
    rpc.verified().map(|v| NodeLimit::new(v.rules, height, at.elapsed()))
}

/// Whether the node's staking answer is within `limit`: false when the node is further than the
/// wallet can tell, an error when its epochs are not those of its height.
fn admits(limit: &NodeLimit, info: &StakingInfo) -> Result<bool, WalletError> {
    if info.height > limit.height {
        return Ok(false);
    }
    let epoch = limit.epoch_of(info.height + 1);
    if info.epoch != epoch || info.epoch_blocks != limit.epoch_blocks || info.late.iter().any(|(e, _)| *e >= epoch) {
        return Err(WalletError::Node("the node's staking epochs do not match its height".into()));
    }
    Ok(true)
}

/// Whether the chain shows that another installation of these keys attests for a bond of the
/// wallet at `wallet_path`: a vote of the last epochs, or a weekly voting key of this week or the
/// next, that this installation's journal did not sign. Returns the node's epoch then.
pub fn attested_elsewhere(wallet_path: &Path, key: &[u8; 32], chain: &ChainId, rpc: &mut dyn NodeRpc) -> Result<Option<u64>, WalletError> {
    let ks = read_keystore(wallet_path, key, chain)?;
    let info = staking_info(rpc)?;
    let jp = journal_path(wallet_path);
    let own = match jp.exists().then(|| StakeHistory::open_self_anchored(&jp)) {
        Some(Ok(h)) => Some(h),
        Some(Err(e @ (HistoryError::Busy | HistoryError::Io(_)))) => return Err(history_err(e)),
        // One that is missing or damaged signed nothing this installation knows of.
        Some(Err(_)) | None => None,
    };
    let mut duties: Vec<(u64, [u8; 32])> = (info.epoch.saturating_sub(ELSEWHERE_EPOCHS)..=info.epoch).map(|e| (e, checkpoint_duty_id())).collect();
    if rpc.call("getfinality", json!({})).is_ok_and(|f| f.get("weekly").is_some_and(Value::is_object)) {
        let week = info.epoch / WEEK_EPOCHS;
        duties.extend([week, week + 1].into_iter().filter(|w| *w > 1).map(|w| ((w - 1) * WEEK_EPOCHS, KeyTerm::Week(w).duty_id())));
    }
    for hb in ks.bonds.iter().filter(|b| info.epoch < b.unlock_epoch) {
        let bytes: [u8; 32] = hex::decode(&hb.stake_secret).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| WalletError::Format("keystore stake secret".into()))?;
        let secret = StakeSecret::from_backup(Zeroizing::new(bytes)).map_err(|e| WalletError::Format(format!("{e}")))?;
        let bond_commitment = hex64(&hb.commitment, "bond commitment")?;
        for (epoch, duty_id) in &duties {
            let ours = ReservationKey { chain_id: *chain, duty_id: *duty_id, epoch: *epoch, bond_commitment };
            if own.as_ref().is_some_and(|h| h.reservation(&ours).is_some()) {
                continue;
            }
            let nullifier = secret.vote_nullifier(chain, *epoch, duty_id);
            if !rpc.call("getvote", json!({"vote_nullifier": hex::encode(nullifier)}))?.is_null() {
                return Ok(Some(info.epoch));
            }
        }
    }
    Ok(None)
}

/// A weekly key registration window (`getfinality.weekly.registration` for the next week,
/// `current_registration` for this week's key that votes from the next epoch).
struct WeeklyWindow {
    week: u64,
    first_period: u64,
    first: u64,
    last: u64,
    current: bool,
    context: TransportAttestationContext,
}

fn weekly_windows(fin: &Value) -> Result<Vec<WeeklyWindow>, WalletError> {
    let mut out = vec![];
    for (field, current) in [("current_registration", true), ("registration", false)] {
        let Some(r) = fin.get("weekly").and_then(|w| w.get(field)).filter(|r| r.is_object()) else { continue };
        let Some(c) = r.get("context").filter(|c| c.is_object()) else { continue };
        let num = |k: &str| crate::stake::height_field(r, k);
        out.push(WeeklyWindow {
            week: num("week")?,
            first_period: num("first_period")?,
            first: num("first_height")?,
            last: num("last_height")?,
            current,
            context: crate::stake::attestation_context(c)?,
        });
    }
    Ok(out)
}

/// The vote nullifier of `hb`'s weekly registration for `term`, proven against `epoch`.
fn registration_nullifier(hb: &HotBond, chain: &ChainId, epoch: u64, term: &KeyTerm) -> Result<Digest64, WalletError> {
    let bytes: [u8; 32] = hex::decode(&hb.stake_secret).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| WalletError::Format("keystore stake secret".into()))?;
    let secret = StakeSecret::from_backup(Zeroizing::new(bytes)).map_err(|e| WalletError::Format(format!("{e}")))?;
    Ok(secret.vote_nullifier(chain, epoch, &term.duty_id()))
}

/// Whether `public_key` is among the keys of a `getvotekeys` answer.
fn has_key(keys: &Value, public_key: &[u8]) -> bool {
    let kid = hex::encode(z0_ledger::finality::key_id(public_key));
    keys.get("keys").and_then(Value::as_array).is_some_and(|ks| ks.iter().any(|k| k.get("key_id").and_then(Value::as_str) == Some(kid.as_str())))
}

/// Whether `public_key` is among the keys of a `getvotekeys` answer and was ejected.
fn key_ejected(keys: &Value, public_key: &[u8]) -> bool {
    let kid = hex::encode(z0_ledger::finality::key_id(public_key));
    keys.get("keys")
        .and_then(Value::as_array)
        .is_some_and(|ks| ks.iter().any(|k| k.get("key_id").and_then(Value::as_str) == Some(kid.as_str()) && k.get("ejected").and_then(Value::as_bool) == Some(true)))
}

/// Whether the weekly keys of a `getvotekeys` answer, not ejected, and `queued` more weight
/// reach the quorum of the `getfinality` parameters against their week's denominator. A node
/// that does not say counts as a quorum, as before.
fn weekly_quorum(fin: &Value, keys: &Value, queued: u64) -> bool {
    let param = |k: &str| fin.get("params").and_then(|p| p.get(k)).and_then(Value::as_u64);
    let (Some(num), Some(den), Some(total)) = (param("quorum_numerator"), param("quorum_denominator"), keys.get("weekly_denominator").and_then(Value::as_u64)) else {
        return true;
    };
    let weight: u64 = keys
        .get("keys")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|k| k.get("weekly").and_then(Value::as_bool) == Some(true) && k.get("ejected").and_then(Value::as_bool) != Some(true))
        .filter_map(|k| k.get("denomination").and_then(Value::as_u64))
        .fold(queued, u64::saturating_add);
    total > 0 && u128::from(den) * u128::from(weight) >= u128::from(num) * u128::from(total)
}

/// Whether `getfinality` says registrations name their bond.
fn names_bond(fin: &Value) -> bool {
    fin.get("params").and_then(|p| p.get("bond_forfeit")).and_then(Value::as_bool).unwrap_or(false)
}

/// The end tag (exit tag) of a keystore bond.
fn hot_end_tag(hb: &HotBond, chain: &ChainId) -> Result<Digest64, WalletError> {
    let bytes: [u8; 32] = hex::decode(&hb.stake_secret).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| WalletError::Format("keystore stake secret".into()))?;
    let secret = StakeSecret::from_backup(Zeroizing::new(bytes)).map_err(|e| WalletError::Format(format!("{e}")))?;
    Ok(secret.exit_tag(chain))
}

/// The height of epoch `epoch`'s snapshot anchor (the note root after block `epoch * L`).
pub fn snapshot_height(epoch: u64, epoch_blocks: u64) -> u64 {
    epoch * if epoch_blocks == 0 { EPOCH_BLOCKS } else { epoch_blocks }
}

fn block_count(rpc: &mut dyn NodeRpc) -> Result<u64, WalletError> {
    rpc.call("getblockcount", json!({}))?.as_u64().ok_or_else(|| WalletError::Format("node response: getblockcount".into()))
}

/// The key periods of staking epoch `epoch`, of `periods`, in which the voting key `key` cast a
/// counted vote for a bond of `denomination` (`getparticipation`).
fn voted_periods(rpc: &mut dyn NodeRpc, epoch: u64, key: &Digest64, periods: u64, denomination: u64) -> Result<u64, WalletError> {
    rpc.call("getparticipation", json!({"epoch": epoch, "key_id": hex::encode(key), "denomination": denomination}))?
        .get("voted")
        .and_then(Value::as_u64)
        .filter(|v| *v <= periods)
        .ok_or_else(|| WalletError::Format("node response: getparticipation".into()))
}

fn voter_bond(hb: &HotBond) -> Result<VoterBond, WalletError> {
    let k: [u8; 32] = hex::decode(&hb.stake_secret).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| WalletError::Format("keystore stake secret".into()))?;
    let v: [u8; 32] = hex::decode(&hb.voting_seed).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| WalletError::Format("keystore voting seed".into()))?;
    Ok(VoterBond { label: hb.index, voting_seed: Zeroizing::new(v), stake_secret: Zeroizing::new(k) })
}

/// A claim capability nobody can spend from and nobody can link: keys derived from the
/// registration's session seed and period (a registration's claim is never paid).
fn throwaway_capability(chain: &ChainId, seed: &Zeroizing<[u8; 32]>, q: u64) -> Result<Vec<u8>, WalletError> {
    let qb = q.to_be_bytes();
    let owner = AuthorizationKey::from_backup_seed(derived32(&[SESSION_DOMAIN, b"throwaway-owner", seed.as_slice(), &qb])).map_err(|e| WalletError::Keys(format!("{e:?}")))?;
    let a = derived32(&[SESSION_DOMAIN, b"throwaway-kem-a", seed.as_slice(), &qb]);
    let b = derived32(&[SESSION_DOMAIN, b"throwaway-kem-b", seed.as_slice(), &qb]);
    let mut kem_seed = Zeroizing::new([0u8; 64]);
    kem_seed[..32].copy_from_slice(a.as_slice());
    kem_seed[32..].copy_from_slice(b.as_slice());
    let kem = z0_crypto::RecipientKey::from_backup_seed(kem_seed).map_err(|e| WalletError::Keys(format!("{e:?}")))?;
    let nf = z0_relation::NullifierSecret::from_bytes(*derived32(&[SESSION_DOMAIN, b"throwaway-nf", seed.as_slice(), &qb]));
    let cap = z0_relation::RecipientCapability::new(*chain, &owner.public_key(), &kem.public_key(), &nf).map_err(|e| WalletError::Keys(format!("{e:?}")))?;
    Ok(cap.to_bytes())
}

fn signing_err(e: SigningError) -> WalletError {
    match e {
        SigningError::History(HistoryError::Conflict) => {
            WalletError::Format("refused: the anti-double-sign journal holds a different checkpoint or message for this bond and epoch".into())
        }
        SigningError::History(HistoryError::BelowBarrier) => WalletError::Format("refused: epoch at or below the restore barrier".into()),
        other => WalletError::Format(format!("signing: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAIN: ChainId = [0x42; 32];
    const L: u64 = 1440;
    const D: u64 = z0_stake::DENOMINATIONS[0].atomic();

    /// A node in epoch 20 without any vote on chain.
    #[derive(Default)]
    struct Fake {
        third_party: bool,
        height: u64,
        /// Finality with duty-weighted claims, and the answer to `getparticipation`.
        participation: Option<Value>,
        /// Calls of `getparticipation`.
        asked: usize,
        /// The snapshot anchor of every epoch.
        anchor: Option<Digest64>,
        /// The method that fails.
        fails: Option<&'static str>,
        /// Statements of the calls of `submitattestation`.
        submitted: Vec<Value>,
        /// Vote nullifiers on chain (hex).
        voted: BTreeSet<String>,
        /// The chain has weekly voting keys.
        weekly: bool,
        /// The network's rules, as a client that checks headers knows them.
        rules: Option<crate::headers::LightRules>,
        /// The epoch the node claims, whatever its height.
        claims_epoch: Option<u64>,
    }

    impl NodeRpc for Fake {
        fn call(&mut self, method: &str, params: Value) -> Result<Value, WalletError> {
            if method == "submitattestation" {
                self.submitted.push(params["statement_hex"].clone());
            }
            if self.fails == Some(method) {
                return Err(WalletError::Node(format!("{method} refused")));
            }
            let epoch = self.claims_epoch.unwrap_or((self.height + 1) / L);
            let anchor = hex::encode(self.anchor.unwrap_or([0x33; 64]));
            let context = |e: u64| {
                json!({
                    "chain_id": hex::encode(CHAIN), "protocol_version": 1, "validation_tag": "22".repeat(32), "snapshot_anchor": anchor,
                    "epoch": e, "checkpoint_id": hex::encode([e as u8; 64]), "reward_budget": 1_000_000, "eligible_weight": 10 * D,
                })
            };
            Ok(match method {
                "getstakinginfo" => json!({
                    "enabled": true, "height": self.height, "attestation_context": context(epoch),
                    "attestation_window": {"epoch": epoch, "first_height": epoch * L + 60, "last_height": epoch * L + L - 1},
                    "late_attestations": [{"epoch": epoch - 1, "context": context(epoch - 1)}],
                    "duty_weighted_from": self.participation.as_ref().map(|_| 0), "vote_periods": 2,
                }),
                "getfinality" => json!({"enabled": self.participation.is_some(), "params": {"bond_forfeit": false}, "weekly": if self.weekly { json!({}) } else { Value::Null }}),
                "getparticipation" => {
                    self.asked += 1;
                    self.participation.clone().unwrap_or_default()
                }
                "getvote" if self.voted.contains(params["vote_nullifier"].as_str().unwrap()) => json!({"registration": "weekly"}),
                "getvote" => Value::Null,
                "getnotepath" => json!({"leaf_index": 0, "siblings": ["0c".repeat(64)]}),
                "submitattestation" => json!({}),
                m => return Err(WalletError::Node(format!("fake node: {m}"))),
            })
        }

        fn third_party(&self) -> bool {
            self.third_party
        }

        fn verified(&mut self) -> Option<crate::headers::Verified<'_>> {
            self.rules.as_ref().map(|rules| crate::headers::Verified { rules, servers: vec![] })
        }
    }

    /// A vote of the last epochs or a weekly voting key on chain that this installation's journal
    /// does not hold belongs to another computer; its own do not count.
    #[test]
    fn another_installation_shows_by_its_votes_and_weekly_keys() {
        let path = wallet_path("elsewhere");
        let key = [9; 32];
        let (hb, anchor) = real_bond();
        crate::stake::save_keystore_for_tests(&path, &key, &CHAIN, vec![hb.clone()]);
        let mut node = Fake { height: 20 * L + 70, anchor: Some(anchor), ..Fake::default() };
        let secret = StakeSecret::from_backup(Zeroizing::new([7; 32])).unwrap();
        let vote = |epoch: u64, duty: &[u8; 32]| hex::encode(secret.vote_nullifier(&CHAIN, epoch, duty));
        let checkpoint = checkpoint_duty_id();
        let found = |node: &mut Fake| attested_elsewhere(&path, &key, &CHAIN, node).unwrap();
        assert_eq!(found(&mut node), None);
        assert!(!journal_path(&path).exists(), "a look makes no journal");
        for (epoch, elsewhere) in [(17, None), (18, Some(20)), (20, Some(20))] {
            node.voted = [vote(epoch, &checkpoint)].into();
            assert_eq!(found(&mut node), elsewhere, "a vote for epoch {epoch}");
        }
        // Epoch 20 is in week 2: its key is proven against epoch 7, the next week's against 14.
        node.weekly = true;
        for (week, epoch, elsewhere) in [(2, 7, Some(20)), (3, 14, Some(20)), (1, 0, None), (4, 21, None)] {
            node.voted = [vote(epoch, &KeyTerm::Week(week).duty_id())].into();
            assert_eq!(found(&mut node), elsewhere, "the key of week {week}");
        }
        // This installation's own vote is no other computer's.
        node.voted.clear();
        let mut d = daemon(&path, &mut node);
        node.height = 21 * L + 70;
        let info = staking_info(&mut node).unwrap();
        assert!(d.attest_bond(&mut node, &info, &hb, &checkpoint, &mut StepReport::default(), &AtomicBool::new(false)).unwrap());
        drop(d);
        node.voted = [vote(21, &checkpoint)].into();
        assert_eq!(found(&mut node), None);
        node.voted.insert(vote(20, &checkpoint));
        assert_eq!(found(&mut node), Some(21));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// The barrier of a new journal and the epochs of a step follow a public node only as far as
    /// the wallet has checked the chain.
    #[test]
    fn a_public_node_cannot_move_the_epochs_past_the_chain() {
        let path = wallet_path("limit");
        let rules = crate::headers::LightRules::from_params(&z0_node::NetworkParams::dev(1)).unwrap();
        let mut node = Fake { third_party: true, height: 20 * L + 70, rules: Some(rules), ..Fake::default() };
        let start = |node: &mut Fake, checked: u64| {
            let cfg = DaemonConfig { checked_height: Some(checked), ..DaemonConfig::default() };
            StakingDaemon::start_with_rng(&path, Zeroizing::new([9; 32]), CHAIN, node, cfg, || 0.0)
        };
        // Ahead of the wallet, or with epochs that are not those of its height: no journal yet.
        assert!(start(&mut node, 20 * L - 200).err().unwrap().to_string().contains(AHEAD_OF_WALLET));
        node.claims_epoch = Some(100_000);
        assert!(start(&mut node, 20 * L + 60).err().unwrap().to_string().contains("do not match its height"));
        assert!(!journal_path(&path).exists());
        // A node behind the wallet does not lower the barrier.
        node.claims_epoch = None;
        node.height = 18 * L + 70;
        let (mut d, start) = start(&mut node, 20 * L + 60).unwrap();
        assert_eq!(start.barrier, Some(20));
        node.height = 20 * L + 70;
        assert!(d.step(&mut node).unwrap().messages.is_empty());
        node.height = 30 * L;
        assert_eq!(d.step(&mut node).unwrap().messages, [AHEAD_OF_WALLET]);
        d.set_checked_height(30 * L);
        assert!(d.step(&mut node).unwrap().messages.is_empty());
        node.claims_epoch = Some(400);
        assert!(d.step(&mut node).is_err());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    fn wallet_path(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("z0-stake-daemon-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("wallet.json")
    }

    fn bond() -> HotBond {
        HotBond {
            index: 3,
            commitment: "11".repeat(64),
            denomination: 1000,
            activation_epoch: 9,
            unlock_epoch: u64::MAX,
            opening: String::new(),
            stake_secret: "07".repeat(32),
            voting_seed: "08".repeat(32),
            claim_capabilities: vec![],
            created_here: false,
        }
    }

    fn daemon(path: &Path, node: &mut Fake) -> StakingDaemon {
        StakingDaemon::start_with_rng(path, Zeroizing::new([9; 32]), CHAIN, node, DaemonConfig::default(), || 0.0).unwrap().0
    }

    /// An attestation for an earlier epoch, or for the epoch that ended during the wait, keeps
    /// its context after a wait for the prover slot; one whose checkpoint changed does not.
    #[test]
    fn a_wait_for_the_prover_slot_keeps_a_late_epochs_context() {
        let path = wallet_path("slot");
        let mut node = Fake { height: 20 * L + 70, ..Fake::default() };
        let mut d = daemon(&path, &mut node);
        let slot = crate::prover_slot::ProverSlot::at(path.with_extension("slot"));
        let mut prover = crate::stake_prover::StakeProver::new("prover".into(), "openvm.toml".into(), "bond.vmexe".into(), "stake.vmexe".into());
        prover.slot = slot.clone();
        d.set_prover(Some(prover));
        let info = staking_info(&mut node).unwrap();
        let (current, late) = (info.context.clone().unwrap(), info.late[0].1.clone());
        let changed = TransportAttestationContext { checkpoint_id: [0xee; 64], ..late.clone() };
        let gone = TransportAttestationContext { epoch: 5, ..late.clone() };
        for (ctx, height, ok) in [(&current, 20 * L + 70, true), (&late, 20 * L + 70, true), (&current, 21 * L + 70, true), (&changed, 20 * L + 70, false), (&gone, 20 * L + 70, false)] {
            node.height = height;
            let held = slot.acquire(&mut || {}).unwrap();
            let free = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(100));
                drop(held);
            });
            assert_eq!(d.take_slot(&mut node, ctx).is_ok(), ok, "epoch {} at {height}", ctx.epoch);
            free.join().unwrap();
        }
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// A bond whose keys cast no counted vote is logged as unpaid once and asked for again after
    /// `resubmit_after_blocks`; an answer without the count is an error, not a zero.
    #[test]
    fn a_claim_without_votes_is_asked_for_again() {
        let path = wallet_path("unpaid");
        let mut node = Fake { height: 19 * L + 70, participation: Some(json!({"voted": 0})), ..Fake::default() };
        let mut d = daemon(&path, &mut node);
        let (hb, duty, no) = (bond(), checkpoint_duty_id(), AtomicBool::new(false));
        node.height = 20 * L + 70;
        let mut rep = StepReport::default();
        let mut attest = |d: &mut StakingDaemon, node: &mut Fake| {
            let info = staking_info(node).unwrap();
            d.attest_bond(node, &info, &hb, &duty, &mut rep, &no).map_err(|e| e.to_string())
        };
        // the weekly key and both per-period keys
        assert_eq!((attest(&mut d, &mut node), node.asked), (Ok(true), 3));
        assert_eq!((attest(&mut d, &mut node), node.asked), (Ok(false), 3));
        node.height += d.cfg.resubmit_after_blocks;
        assert_eq!((attest(&mut d, &mut node), node.asked), (Ok(false), 6));
        assert_eq!(d.log().events.iter().filter(|e| e.status == "unpaid").count(), 1);
        for wrong in [json!({}), json!({"voted": 3}), Value::Null] {
            node.height += d.cfg.resubmit_after_blocks;
            node.participation = Some(wrong);
            assert!(attest(&mut d, &mut node).unwrap_err().contains("getparticipation"));
        }
        assert_eq!(rep.messages.len(), 1, "{:?}", rep.messages);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// A bond of `D` that attests from epoch 9 to 51, and the anchor its path in [`Fake`] leads to.
    fn real_bond() -> (HotBond, Digest64) {
        let auth = |seed: u8| AuthorizationKey::from_backup_seed(Zeroizing::new([seed; 32])).unwrap();
        let nf = z0_relation::NullifierSecret::from_bytes([6; 32]);
        let secret = StakeSecret::from_backup(Zeroizing::new([7; 32])).unwrap();
        let parameters = z0_stake::BondParameters { chain_id: CHAIN, creation_version: 1, denomination: Amount::from_atomic(D), activation_epoch: 9, unlock_epoch: 52, serial: [10; 32] };
        let note = BondNote::new(parameters, &auth(1).public_key(), &auth(8).public_key(), &nf, &secret, [11; 32]).unwrap();
        let kem = z0_crypto::RecipientKey::from_backup_seed(Zeroizing::new([5; 64])).unwrap();
        let capability = z0_relation::RecipientCapability::new(CHAIN, &auth(4).public_key(), &kem.public_key(), &nf).unwrap();
        let mut hb = bond();
        hb.commitment = hex::encode(note.commitment());
        hb.denomination = D;
        hb.unlock_epoch = 52;
        hb.opening = hex::encode(note.private_opening_bytes());
        hb.claim_capabilities = vec![hex::encode(capability.to_bytes()); 43];
        let anchor = MerklePath::new(0, vec![[0x0c; 64]]).unwrap().root(&CHAIN, &note.commitment());
        (hb, anchor)
    }

    /// A claim follows the votes the node counts until the journal holds its statement, and is the
    /// same statement from then on. One the node refuses waits `resubmit_after_blocks`.
    #[test]
    fn a_claim_follows_the_counted_votes_until_it_is_signed() {
        let path = wallet_path("binding");
        let (hb, anchor) = real_bond();
        let mut node = Fake { height: 19 * L + 70, participation: Some(json!({"voted": 2})), anchor: Some(anchor), ..Fake::default() };
        let mut d = daemon(&path, &mut node);
        let (duty, no) = (checkpoint_duty_id(), AtomicBool::new(false));
        node.height = 20 * L + 70;
        // the journal starts with its barrier record
        let held = d.signer.history().len();
        let mut rep = StepReport::default();
        let mut attest = |d: &mut StakingDaemon, node: &mut Fake| {
            let info = staking_info(node).unwrap();
            d.attest_bond(node, &info, &hb, &duty, &mut rep, &no).map_err(|e| e.to_string())
        };
        // Two periods are counted, but the step ends before anything is signed.
        node.fails = Some("getnotepath");
        assert!(attest(&mut d, &mut node).unwrap_err().contains("getnotepath"));
        assert_eq!((d.log().bindings.len(), d.log().bindings[0].voted, d.signer.history().len()), (1, 2, held));
        // One period is left after a reorg: the claim is for that one.
        node.participation = Some(json!({"voted": 1}));
        node.fails = Some("submitattestation");
        assert!(attest(&mut d, &mut node).unwrap_err().contains("submitattestation"));
        assert_eq!((d.log().bindings.len(), d.log().bindings[0].voted, d.signer.history().len()), (1, 1, held + 1));
        node.height += d.cfg.resubmit_after_blocks - 1;
        assert_eq!((attest(&mut d, &mut node), node.submitted.len()), (Ok(false), 1));
        // Signed by now: the count that came back changes nothing.
        node.participation = Some(json!({"voted": 2}));
        node.fails = None;
        node.height += 1;
        assert_eq!((attest(&mut d, &mut node), node.submitted.len()), (Ok(true), 2));
        assert_eq!(node.submitted[0], node.submitted[1]);
        assert_eq!(rep.submitted, [(3, 20, 50_000)]);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// A new journal never signs at or below its barrier on the word of a third-party node; with
    /// the wallet's own node the restore check waits for the end of the window.
    #[test]
    fn a_new_journal_skips_its_barrier_epochs_with_a_third_party_node() {
        for third_party in [true, false] {
            let path = wallet_path(if third_party { "barrier-public" } else { "barrier-own" });
            let mut node = Fake { third_party, height: 20 * L + 70, ..Fake::default() };
            let mut d = daemon(&path, &mut node);
            assert_eq!(d.barrier(), Some(20));
            let info = staking_info(&mut node).unwrap();
            let (hb, duty, no) = (bond(), checkpoint_duty_id(), AtomicBool::new(false));
            let mut rep = StepReport::default();
            if !third_party {
                assert!(!d.attest_bond(&mut node, &info, &hb, &duty, &mut rep, &no).unwrap());
                assert_eq!(rep.waiting, [(3, info.window_last - (L - 61) / 4)]);
                assert!(rep.skipped.is_empty());
                continue;
            }
            let late = StakingInfo { epoch: 19, context: Some(info.late[0].1.clone()), window_first: info.height + 1, window_last: info.height + 1, ..info.clone() };
            for (i, epoch) in [(&late, 19), (&info, 20)] {
                assert!(d.attest_bond(&mut node, i, &hb, &duty, &mut rep, &no).unwrap());
                assert!(!d.attest_bond(&mut node, i, &hb, &duty, &mut rep, &no).unwrap());
                assert_eq!(d.log().events.iter().map(|e| (e.epoch, e.status.as_str())).filter(|e| e.0 == epoch).collect::<Vec<_>>(), [(epoch, "barrier")], "logged once");
            }
            assert!(rep.waiting.is_empty() && rep.submitted.is_empty());
            assert_eq!(rep.skipped, [(3, 19), (3, 19), (3, 20), (3, 20)]);
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
        }
    }
}
