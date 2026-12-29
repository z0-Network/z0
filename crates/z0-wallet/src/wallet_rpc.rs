//! The exchange wallet API behind `z0-wallet-rpc`: JSON-RPC over HTTP on localhost with a
//! bearer token, like z0d. Transport-independent here so tests call [`WalletService::handle`].
//!
//! Request `{"method": "...", "params": {...}}`, answer `{"result": ...}` or `{"error": "..."}`.
//! Amounts are integers in atoms (1 Z0 = 100000000 atoms).
//!
//! * `get_height` -> `{height, finalized_height, synced_unix, sync_error}`.
//! * `refresh` -> sync with z0d and trial-decrypt new payments now. Without a background sync
//!   every read method below does it first. With one ([`WalletService::background_sync`], the
//!   server's default) reads answer from memory at once and `synced_unix` says how current they
//!   are; a sync runs on a copy of the wallet, so neither reads nor jobs wait for the node.
//! * `get_balance` -> `{balance, unlocked, immature, pending_out, height, finalized_height,
//!   per_subaddress: [{index, balance, unlocked}]}`. `unlocked` = spendable now (final, mature,
//!   not locked by a pending send). `confirming` = received payments and own change not yet
//!   final, spendable from height `confirming_at` (0: none).
//! * `get_address` -> the primary address (and its short address on a note version 3 network).
//!   `get_address` also gives `long_address`, `short_state` (`not_registered`, `confirming`,
//!   `usable`, `unsupported`, null when the node did not say), `short_registered` and
//!   `short_usable`. `new_address {label?, require_registered?}` (alias `getnewaddress`) ->
//!   `{index, address, long_address, short_address, usable, warning, label}`: on a note
//!   version 3 network `address` is the tagged short address and `long_address` the wallet's
//!   long address, which carries no tag. `usable` false: the short address is not usable yet
//!   (`warning` says why, else null, `require_registered` refuses instead). `z0-wallet-rpc
//!   --auto-register` registers the short address with the first incoming funds.
//!   `list_addresses` -> `[{index, address, label, balance}]` (index 0 is the primary).
//!   On a note version 3 network a subaddress is the wallet's short address with a tag (69
//!   characters), payable once the wallet's address is registered:
//!   `register_address {fee?}` -> `{job, status}` (a payment to this wallet that registers it;
//!   the registry burn is added to the fee; `job` is null with the reason in `status` when the
//!   network has no registry or the address is registered already), and `get_registration` ->
//!   `{supported, short_address, registered, final, height, burn}`.
//!   `register_addresses {addresses, fee?}` -> `{job, status, registering}`: one payment that
//!   registers up to 32 other version 3 addresses (a pool's miners), each for the burn.
//! * `get_reward_account` -> `{supported, registered, maturity_blocks, total, claimable,
//!   credits: [{height, atoms, claimable_from}]}`: mining credits paid to the wallet's registered
//!   address (docs/issuance.md). `claim_rewards` -> `{requested, claimable, status}`: asks z0d
//!   to claim them as one note to this wallet in the blocks built from its templates
//!   (`requested` false, the reason in `status`, without an account or credits).
//! * `get_transfers {in?: true, out?: true, min_height?: 0, subaddress?}` -> `{transfers: [{type,
//!   amount, fee, subaddress, address, label, height, confirmations, final, safe, commitment, id,
//!   kind, spent}], height, finalized_height, credit_depth}`. `safe`: final, or `credit_depth`
//!   confirmations deep while finality is off or stalled ([`crate::transfers::is_safe`],
//!   [`WalletService::with_credit_depth`]); credit deposits when safe.
//! * `transfer {address, amount, fee?: 0, max_inputs?: 4, consolidate?: true, request_id?}` ->
//!   `{job, status}` at once. With `request_id` (1..=64 printable ASCII characters, chosen by the
//!   caller, one per payout) the call is safe to repeat: a second call with the same id starts
//!   nothing and answers `{job, status, payment_id?, commitment?, error?, repeated: true}` for
//!   the first one, also after a restart of the server (ids are stored in the wallet file for
//!   [`REQUEST_ID_KEEP_SECS`], [`WalletService::with_job_keep`]). The same id with another
//!   address, amount or fee is refused. `idempotency_key` is another name for `request_id`.
//!   A transfer that can be paid only once notes on their way are spendable (its change,
//!   deposits below the spend depth) waits for them as `preparing`, up to [`NOTE_WAIT`].
//!   Jobs are records in the wallet file: a restarted server answers for them and takes up
//!   the unfinished ones ([`WalletService::resume_jobs`]). `address` is a full address or a short one (resolved with the node's registry and
//!   checked against its handle; a tag in it credits the recipient's subaddress). A transfer to
//!   the network's burn address (`getburns.burn_address` on z0d) burns the amount in public.
//!   Proving runs in the background (a minute or two with the payment-air prover on a CPU,
//!   about 20 minutes with the OpenVM prover). With
//!   `max_inputs` 2..=8 a payment that needs more notes than that first merges notes in the
//!   background (status `consolidating`, [`crate::consolidate`]; rounds of merges to this wallet,
//!   the merges of a round proven side by side when the server has several provers, each round
//!   waited for until final), then pays. `get_transfer_status {job}` -> `{job, status:
//!   "preparing" | "consolidating" | "proving" | "submitted" | "unconfirmed" | "failed",
//!   elapsed_seconds, error?, payment_id?, commitment?, fee, amount, merges, state, kind,
//!   request_id, created_unix, confirmations}`. `state` is the job in the words of
//!   [`crate::journal`]: `queued`, `proving`, `sent`, `confirmed`, `failed` or `unknown`.
//!   `list_jobs {state?, kind?, since?, limit?}` -> `{jobs: [...], height}`: the jobs the wallet
//!   file holds, oldest first, each as `get_transfer_status` shows it (`since`: changed at or
//!   after these unix seconds). A submitted payment that leaves its window unmined fails. `unconfirmed`: the
//!   payment was sent and the node's answer was lost (`error` says how). It may be mined; its
//!   inputs stay locked until it is, or until its window passes. Do not send it again before
//!   `get_transfers` shows it or the lock is gone.
//! * [`WalletService::keep_notes`] (`z0-wallet-rpc --keep-notes N`) keeps at least N notes of
//!   a minimum size for steady withdrawals: while no job runs it splits the largest notes in
//!   two, payments to the wallet itself (job kind `auto-split`, [`crate::note_split`]).
//! * `consolidate {merge_inputs?: 8, many?: 32, max_merges?: 4}` -> `{job, status, merges}`: when
//!   the wallet holds more than `many` spendable notes, merge the smallest ones in the background
//!   (`merges` planned; the job's status as for `transfer`). [`WalletService::auto_consolidate`]
//!   (`z0-wallet-rpc --auto-consolidate`) does the same on its own every few minutes.
//!   Jobs run at the same time, as many proofs at once as the server has provers
//!   (`z0-wallet-rpc --provers`, `--prover-remote`). A job reserves the notes it plans with, so
//!   a note in a merge or payment under way is locked for every other job. `get_balance.payable_now` is what one
//!   payment of up to 8 notes can spend at this moment, `merging` what is in merges not final.
//! * `prove_payment {commitment | id}` -> `{proof}` (received note by commitment, or a sent
//!   payment by id or recipient output commitment). `verify_payment {proof, address?}` ->
//!   `{valid, amount, address, height, block_id, confirmations, final, ...}`.
//! * `validate_address {address}` -> `{valid, form, registered, network, fingerprint,
//!   subaddress (index of this wallet or null), note_version, payable, error?}`. `form` is
//!   `short` or `long`, `registered` what the node's registry says (null without an answer or
//!   for a version 2 address). A short address the registry does not hold is not payable. `payable` is false, with `error`, for a
//!   well-formed address of another note version: it cannot be converted and `transfer`
//!   refuses it.
//!
//! A watch-only wallet answers everything except `transfer` (refused: no spending keys) and
//! `new_address` with an incoming-only view key.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use z0_relation::WalletKeys;

use crate::consolidate::{merge_request, merges_in_flight, merging, not_payable_yet, payable_now, plan_for_payment, plan_tidy, MAX_ROUNDS};
use crate::node::NodeRpc;
use crate::note_split::{payable_soon, plan_splits, splits_in_flight, SPLIT_LABEL};
use crate::prover_slot::ProverSlot;
use crate::rewards::{RewardAccount, RewardAccountState};
use crate::scan::{JobDestination, JobRecord, Note, PendingSpend, ScanState, TransferRequest};
use crate::send::{
    expected_submitted, fee_floor_of_shape, prepare_send_many, prepare_send_notes_with, prepare_send_with, record_pending, resolve_short_address, select_inputs, short_address_state,
    submit_outcome, Payee, PreparedSend, SendOptions, SendRequest, ShortState, SubmitOutcome, MAX_MULTI_INPUTS, MAX_RECIPIENTS, MAX_REGISTRATIONS,
};
use crate::journal::{self, Outcome, Outcomes};
use crate::{payproof, receive, sync, transfers, Wallet, WalletError};

/// How long a `transfer` request id and a finished job are remembered by default: 30 days.
pub const REQUEST_ID_KEEP_SECS: u64 = 30 * 86_400;
/// Most jobs one `list_jobs` answer lists unless the caller says otherwise.
const LIST_JOBS: usize = 1000;
/// Notes a transfer spends unless the caller says otherwise; one that needs more merges first.
pub const TRANSFER_INPUTS: usize = 4;

/// How long a transfer waits, `queued`, for notes on their way before it fails: 30 minutes.
pub const NOTE_WAIT: Duration = Duration::from_secs(1800);

/// Most merges of one pass of the automatic consolidation.
pub const AUTO_MERGES: usize = 4;

/// Makes a node client per request (HTTP in the binary, in-process in tests).
pub type NodeFactory = Arc<dyn Fn() -> Box<dyn NodeRpc> + Send + Sync>;
/// Turns a prepared payment into proof bytes (the external prover in the binary).
pub type ProveFn = Arc<dyn Fn(&PreparedSend, &AtomicBool) -> Result<Vec<u8>, WalletError> + Send + Sync>;
/// Compares the prover's payment suite with the node's (`getpaymentsuites`) before a witness is
/// built: kind, key manifest, parameter set, active for the next block.
pub type SuiteCheck = Arc<dyn Fn(&mut dyn NodeRpc) -> Result<(), WalletError> + Send + Sync>;

/// A configured prover as the service uses it: [`ProveFn`], the payment suite its proofs are
/// submitted as, and the check against the node (none for the OpenVM prover, suite 1).
pub fn prover_from_config(cfg: crate::ProverConfig) -> (ProveFn, u16, Option<SuiteCheck>) {
    let suite = cfg.proof_suite();
    let check: Option<SuiteCheck> = cfg.pa2.is_some().then(|| {
        let cfg = cfg.clone();
        Arc::new(move |rpc: &mut dyn NodeRpc| crate::check_suite(&cfg, rpc)) as SuiteCheck
    });
    let prove: ProveFn = Arc::new(move |prepared, cancel| crate::prove(&cfg, &prepared.prover_input, &mut |_| {}, cancel).map(|o| o.proof));
    (prove, suite, check)
}

/// As [`prover_from_config`] for `n` provers that prove at the same time (at least one, and one
/// per address in `remotes`): prover `i` is the `pa2-prover serve` behind the TCP address
/// `remotes[i]` when there is one, else its own `pa2-prover serve` on this machine. A remote
/// prover that fails or takes longer than `remote_limit` for a proof is replaced by the local
/// one for that proof, which takes `slot` first ([`crate::prover::Pa2Seat`]).
pub fn provers_from_config(cfg: crate::ProverConfig, n: usize, remotes: &[String], remote_limit: Duration, slot: &ProverSlot) -> Result<(Vec<Seat>, u16, Option<SuiteCheck>), WalletError> {
    if n <= 1 && remotes.is_empty() {
        let (prove, suite, check) = prover_from_config(cfg);
        return Ok((vec![Seat { prove, local: true }], suite, check));
    }
    let seats = crate::prover::Pa2Seat::seats(&cfg, n, remotes, remote_limit, slot)?
        .into_iter()
        .map(|seat| {
            let local = seat.is_local();
            let prove: ProveFn = Arc::new(move |prepared, cancel| seat.prove(&prepared.prover_input, &mut |_| {}, cancel).map(|o| o.proof));
            Seat { prove, local }
        })
        .collect();
    let (_, suite, check) = prover_from_config(cfg);
    Ok((seats, suite, check))
}

/// The provers of a later payment suite, its id and its check against the node.
type Later = (Arc<Seats>, u16, Option<SuiteCheck>);

/// The provers and suite of the next proof: the newest configured suite whose check passes. When
/// none does, the main suite's error.
fn pick_suite<'a>(pv: &'a Proving, rpc: &mut dyn NodeRpc) -> Result<(&'a Arc<Seats>, u16), WalletError> {
    let mut later: Vec<&Later> = pv.later.iter().filter(|l| l.1 > pv.suite).collect();
    later.sort_by_key(|l| std::cmp::Reverse(l.1));
    for (seats, suite, check) in later {
        if check.as_ref().is_none_or(|c| c(rpc).is_ok()) {
            return Ok((seats, *suite));
        }
    }
    if let Some(check) = &pv.check {
        check(rpc)?;
    }
    Ok((&pv.seats, pv.suite))
}

/// One prover of the service.
#[derive(Clone)]
pub struct Seat {
    pub prove: ProveFn,
    /// It proves on this machine: the prover slot is taken before its witness is built.
    pub local: bool,
}

/// The service's provers and which of them are free.
struct Seats {
    all: Vec<Seat>,
    free: Mutex<std::collections::BTreeSet<usize>>,
    freed: Condvar,
}

/// A prover taken for one proof; free again on drop.
struct Taken<'a> {
    seats: &'a Seats,
    index: usize,
}

impl Drop for Taken<'_> {
    fn drop(&mut self) {
        self.seats.free.lock().unwrap_or_else(|e| e.into_inner()).insert(self.index);
        self.seats.freed.notify_one();
    }
}

impl Seats {
    fn new(all: Vec<Seat>) -> Self {
        Self { free: Mutex::new((0..all.len()).collect()), all, freed: Condvar::new() }
    }

    /// Wait for a free prover, the first in the configured order.
    fn take(&self, cancel: &AtomicBool) -> Result<Taken<'_>, WalletError> {
        let mut free = self.free.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(index) = free.pop_first() {
                return Ok(Taken { seats: self, index });
            }
            if cancel.load(Ordering::SeqCst) {
                return Err(WalletError::Format("cancelled".into()));
            }
            free = self.freed.wait_timeout(free, Duration::from_millis(250)).unwrap_or_else(|e| e.into_inner()).0;
        }
    }
}

/// What a background job proves with.
#[derive(Clone)]
struct Proving {
    slot: ProverSlot,
    seats: Arc<Seats>,
    node: NodeFactory,
    cancel: Arc<AtomicBool>,
    suite: u16,
    check: Option<SuiteCheck>,
    later: Vec<Later>,
    /// How often a job looks whether its merges are spendable.
    poll: Duration,
    /// Seconds a merged note must be in the chain before the job spends it (0: as soon as the
    /// wallet may spend it).
    own_spend_wait: u64,
    syncer: Arc<Syncer>,
    /// How long a transfer waits for notes on their way.
    note_wait: Duration,
    /// The payment shapes the prover's keys pin.
    shapes: Vec<(usize, usize)>,
}

/// The served wallet. Every mutable access counts as a change.
struct Tracked {
    wallet: Wallet,
    changes: u64,
}

impl std::ops::Deref for Tracked {
    type Target = Wallet;

    fn deref(&self) -> &Wallet {
        &self.wallet
    }
}

impl std::ops::DerefMut for Tracked {
    fn deref_mut(&mut self) -> &mut Wallet {
        self.changes += 1;
        &mut self.wallet
    }
}

/// How long the file may stay behind the chain. A restart scans those blocks again.
const SYNC_SAVE_EVERY: Duration = Duration::from_secs(300);

/// Syncs made on a copy before the wallet is locked for one.
const SYNC_TRIES: usize = 3;

struct State {
    wallet: Tracked,
    path: PathBuf,
    keys: Option<Arc<WalletKeys>>,
    /// [`Tracked::changes`] of what the file holds and when this server wrote it.
    saved: Option<(u64, Instant)>,
}

impl State {
    /// Write the wallet file, unless it holds this state already.
    fn save(&mut self) -> Result<(), WalletError> {
        if self.saved.is_some_and(|(changes, _)| changes == self.wallet.changes) {
            return Ok(());
        }
        // A write that fails is due again at the next sync.
        self.saved = None;
        self.wallet.save(&self.path)?;
        self.saved = Some((self.wallet.changes, Instant::now()));
        Ok(())
    }

    /// Write what a sync found, unless the file was written a short time ago. For state that
    /// comes from the chain alone; a job saves its own steps at once.
    fn save_synced(&mut self) -> Result<(), WalletError> {
        if self.saved.is_some_and(|(_, at)| at.elapsed() < SYNC_SAVE_EVERY) {
            return Ok(());
        }
        self.save()
    }
}

/// Sync with the node and trial-decrypt what is new (from the view key without spending keys).
fn sync_and_receive(wallet: &mut Wallet, keys: Option<&WalletKeys>, rpc: &mut dyn NodeRpc) -> Result<(), WalletError> {
    sync(wallet, rpc)?;
    match keys {
        Some(k) => receive(wallet, k, rpc).map(drop),
        None => crate::receive::receive_watch(wallet, rpc).map(drop),
    }
}

#[derive(Default)]
struct SyncStatus {
    /// Unix seconds of the last sync that succeeded.
    ok_unix: u64,
    error: Option<String>,
    /// A sync was asked for before the next tick.
    asked: bool,
}

/// How the served wallet follows the chain. One sync at a time; it runs on a copy of the
/// wallet, so the wallet stays unlocked while the node answers.
struct Syncer {
    node: NodeFactory,
    running: Mutex<()>,
    status: Mutex<SyncStatus>,
    tick: Condvar,
    /// A background thread syncs: reads answer from memory.
    background: AtomicBool,
}

impl Syncer {
    fn new(node: NodeFactory) -> Self {
        Self { node, running: Mutex::new(()), status: Mutex::new(SyncStatus::default()), tick: Condvar::new(), background: AtomicBool::new(false) }
    }

    /// Sync now (after the sync under way, if any), decide what the chain has decided, save.
    fn run(&self, state: &Shared) -> Result<(), WalletError> {
        let _one = self.running.lock().unwrap_or_else(|e| e.into_inner());
        let r = self.sync_copy(state);
        let mut s = self.status.lock().unwrap_or_else(|e| e.into_inner());
        match &r {
            Ok(()) => {
                s.ok_unix = now_unix();
                s.error = None;
            }
            Err(e) => s.error = Some(e.to_string()),
        }
        r
    }

    /// The copy is taken in when the wallet did not change meanwhile. When a job changed it (it
    /// reserved notes or recorded a payment), a new copy is synced; after [`SYNC_TRIES`] of
    /// them the sync is made on the wallet itself, locked.
    fn sync_copy(&self, state: &Shared) -> Result<(), WalletError> {
        let mut rpc = (self.node)();
        for _ in 0..SYNC_TRIES {
            let (mut copy, before, keys) = {
                let st = state.lock().unwrap();
                (Wallet::clone(&st.wallet), st.wallet.changes, st.keys.clone())
            };
            sync_and_receive(&mut copy, keys.as_deref(), rpc.as_mut())?;
            settle_jobs(copy.scan_mut());
            let mut g = state.lock().unwrap();
            let st = &mut *g;
            if st.wallet.changes == before {
                if !copy.same_content(&st.wallet) {
                    *st.wallet = copy;
                }
                return st.save_synced();
            }
        }
        let mut g = state.lock().unwrap();
        let st = &mut *g;
        let keys = st.keys.clone();
        sync_and_receive(&mut st.wallet, keys.as_deref(), rpc.as_mut())?;
        settle_jobs(st.wallet.scan_mut());
        st.save_synced()
    }

    /// Wait up to `every` or until a sync is asked for.
    fn wait(&self, every: Duration) {
        let mut s = self.status.lock().unwrap_or_else(|e| e.into_inner());
        if !s.asked {
            s = self.tick.wait_timeout(s, every).unwrap_or_else(|e| e.into_inner()).0;
        }
        s.asked = false;
    }

    fn ask(&self) {
        self.status.lock().unwrap_or_else(|e| e.into_inner()).asked = true;
        self.tick.notify_all();
    }

    fn last(&self) -> (u64, Option<String>) {
        let s = self.status.lock().unwrap_or_else(|e| e.into_inner());
        (s.ok_unix, s.error.clone())
    }
}

/// One wallet served over RPC.
pub struct WalletService {
    state: Arc<Mutex<State>>,
    node: NodeFactory,
    syncer: Arc<Syncer>,
    /// `None`: no prover, so no transfers.
    seats: Option<Arc<Seats>>,
    next_job: Mutex<u64>,
    cancel: Arc<AtomicBool>,
    slot: ProverSlot,
    poll: Duration,
    own_spend_wait: u64,
    /// The payment suite the prover's proofs are for (1: the OpenVM prover).
    suite: u16,
    suite_check: Option<SuiteCheck>,
    /// Later payment suites (a suite fork): a proof is made for the newest one the node takes.
    later: Vec<Later>,
    /// Most inputs of one proof (the prover's memory): larger transfers and merges go in steps.
    input_cap: usize,
    /// Confirmations after which a transfer is `safe` while finality is off (0: final only).
    credit_depth: u64,
    /// Seconds request ids and finished jobs are kept.
    job_keep: u64,
    note_wait: Duration,
    /// The payment shapes (inputs, outputs) the prover can prove.
    shapes: Vec<(usize, usize)>,
}

type Shared = Arc<Mutex<State>>;

/// Drop the pending send `id` and its outgoing record.
fn forget_pending(wallet: &mut Wallet, id: &str) {
    wallet.scan_mut().pending.retain(|p| p.id != id);
    wallet.scan_mut().sent.retain(|p| p.id != id);
}

/// The pending-send id under which job `job` reserves notes.
fn hold_id(job: u64) -> String {
    format!("{JOB_TAG}{job}-hold")
}

fn is_hold(p: &PendingSpend) -> bool {
    p.id.starts_with(JOB_TAG) && p.id.ends_with("-hold")
}

/// Reserve notes (by commitment) for job `job`: no other job plans or pays with them. The
/// output of a merge is reserved before it exists and is locked from the block it appears in.
/// Plans are made and reserved under one lock of the wallet, so jobs never share a note.
fn hold(wallet: &mut Wallet, job: u64, commitments: impl IntoIterator<Item = String>) {
    let id = hold_id(job);
    let pending = &mut wallet.scan_mut().pending;
    let at = pending.iter().position(|p| p.id == id).unwrap_or_else(|| {
        pending.push(PendingSpend {
            id,
            inputs: vec![],
            nullifiers: vec![],
            outputs: vec![],
            amount: 0,
            fee: 0,
            change: 0,
            to: "reserved".into(),
            reference_height: 0,
            valid_until_height: u64::MAX,
            created_unix: 0,
            mined_height: None,
            registration: false,
        });
        pending.len() - 1
    });
    for c in commitments {
        if !pending[at].inputs.contains(&c) {
            pending[at].inputs.push(c);
        }
    }
}

/// Take notes out of job `job`'s reservation (a proof of the job locks them itself now).
fn unhold(wallet: &mut Wallet, job: u64, commitments: &[String]) {
    let id = hold_id(job);
    let pending = &mut wallet.scan_mut().pending;
    if let Some(p) = pending.iter_mut().find(|p| p.id == id) {
        p.inputs.retain(|c| !commitments.contains(c));
    }
    pending.retain(|p| p.id != id || !p.inputs.is_empty());
}

fn release_hold(wallet: &mut Wallet, job: u64) {
    let id = hold_id(job);
    wallet.scan_mut().pending.retain(|p| p.id != id);
}

/// The wallet as job `job` plans with it: its own reservation does not lock.
fn job_scan(wallet: &Wallet, job: u64) -> ScanState {
    let id = hold_id(job);
    let mut scan = wallet.scan().clone();
    scan.pending.retain(|p| p.id != id);
    scan
}

/// Whether merges of job `job` are still on their way: handed to the node and not final or
/// expired, or (with `depth` above 0) a reserved note younger than `depth` blocks.
fn merges_pending(scan: &ScanState, job: u64, depth: u64) -> bool {
    let Some(j) = scan.jobs.get(&job) else { return false };
    if scan.pending.iter().any(|p| j.merge_ids.contains(&p.id) && crate::consolidate::unsettled(scan, p)) {
        return true;
    }
    let id = hold_id(job);
    let tip = scan.cursor().map_or(0, |c| c.height);
    let Some(held) = scan.pending.iter().find(|p| p.id == id).filter(|_| depth > 0) else { return false };
    scan.notes.iter().any(|n| n.spent_height.is_none() && held.inputs.contains(&n.commitment) && n.height.saturating_add(depth) > tip.saturating_add(1))
}

/// Blocks a merged note must have before the job spends it, from the option stated in time
/// and the network's block time.
fn own_spend_depth(pv: &Proving, rpc: &mut dyn NodeRpc) -> Result<u64, WalletError> {
    if pv.own_spend_wait == 0 {
        return Ok(0);
    }
    let target = rpc.call("getinfo", json!({}))?.get("block_target_seconds").and_then(Value::as_u64).filter(|t| *t > 0).unwrap_or(30);
    Ok(pv.own_spend_wait.div_ceil(target))
}

/// The payment of background job `job`, or one of its merges (`notes` given): a free prover
/// first (and the prover slot when it proves on this machine), then the witness with the
/// wallet locked (its inputs are locked at once by a
/// placeholder pending send under `tag`, which replaces the job's reservation of them), the
/// proof without the lock on a free prover, then record, save and
/// only then submit. A server stopped at any point leaves either the placeholder (nothing was
/// sent) or the payment under its id with the job as `sending`. Returns the node's answer (or
/// that it was lost) and the recipient output.
#[allow(clippy::too_many_arguments)]
fn job_send(
    state: &Shared,
    rpc: &mut dyn NodeRpc,
    pv: &Proving,
    job: u64,
    tag: &str,
    req: SendRequest,
    more: Vec<Payee>,
    notes: Option<Vec<Note>>,
    max_inputs: usize,
    opts: SendOptions,
) -> Result<(SubmitOutcome, String), WalletError> {
    let merge = notes.is_some();
    // The prover must prove for a suite the node accepts in the next block, with the node's keys
    // and parameter set: refuse here, before any note is locked or any witness leaves the wallet.
    let (seats, suite) = pick_suite(pv, rpc)?;
    let taken = seats.take(&pv.cancel)?;
    let prover = &seats.all[taken.index];
    if !merge {
        set_job(state, job, |j| "proving".clone_into(&mut j.status));
    }
    let guard = if prover.local { Some(pv.slot.acquire(&mut || {})?) } else { None };
    pv.syncer.run(state)?;
    let prepared = {
        let mut g = state.lock().unwrap();
        let st = &mut *g;
        let keys = st.keys.clone().ok_or_else(|| WalletError::Keys("watch-only".into()))?;
        let keys = keys.as_ref();
        match &notes {
            Some(n) => unhold(&mut st.wallet, job, &n.iter().map(|x| x.commitment.clone()).collect::<Vec<_>>()),
            None => release_hold(&mut st.wallet, job),
        }
        let prepared = match notes {
            Some(n) => prepare_send_notes_with(&st.wallet, keys, rpc, &req, n, &opts),
            None if !more.is_empty() => {
                let first = Payee { recipient: req.recipient.clone(), label: req.label.clone(), amount: req.amount, tag: opts.tag };
                let payees: Vec<Payee> = std::iter::once(first).chain(more).collect();
                prepare_send_many(&st.wallet, keys, rpc, &payees, req.fee, max_inputs, &pv.shapes)
            }
            None => prepare_send_with(&st.wallet, keys, rpc, &req, max_inputs, &opts),
        };
        let prepared = match prepared {
            Ok(p) => p,
            Err(e) => {
                // The set asked of a public node is kept for the next attempt.
                st.save()?;
                return Err(e);
            }
        };
        // Lock the inputs at once so another job does not pick them while proving.
        let placeholder = crate::send::Submitted { id: tag.to_string(), reference_height: prepared.reference_height, valid_until_height: prepared.valid_until_height };
        record_pending(&mut st.wallet, &prepared, &placeholder, 0);
        st.save()?;
        prepared
    };
    let proof = (prover.prove)(&prepared, &pv.cancel);
    drop(guard);
    drop(taken);
    let (proof, expected) = {
        let mut g = state.lock().unwrap();
        let st = &mut *g;
        forget_pending(&mut st.wallet, tag);
        let proof = match proof {
            Ok(p) => p,
            Err(e) => {
                st.save()?;
                return Err(e);
            }
        };
        // Recorded under the id the node will give it, and saved, before it is sent.
        let expected = expected_submitted(&prepared, &proof, suite);
        record_pending(&mut st.wallet, &prepared, &expected, now_unix());
        if let Some(j) = st.wallet.scan_mut().jobs.get_mut(&job) {
            if merge {
                j.merge_ids.push(expected.id.clone());
            } else {
                j.status = "sending".into();
                j.payment_id = Some(expected.id.clone());
                j.commitment = Some(prepared.recipient_commitment.clone());
                if !prepared.more.is_empty() {
                    j.commitments = std::iter::once(prepared.recipient_commitment.clone()).chain(prepared.more.iter().map(|o| o.commitment.clone())).collect();
                }
            }
            j.updated_unix = now_unix();
        }
        if merge {
            // The merged note is the job's from the block it appears in.
            hold(&mut st.wallet, job, [prepared.recipient_commitment.clone()]);
        }
        if let Err(e) = st.save() {
            forget_pending(&mut st.wallet, &expected.id);
            return Err(e);
        }
        (proof, expected)
    };
    let outcome = submit_outcome(rpc, &prepared, &proof, suite);
    let mut g = state.lock().unwrap();
    let st = &mut *g;
    match &outcome {
        // The node refused it or was not reached: this payment does not exist.
        Err(_) => {
            forget_pending(&mut st.wallet, &expected.id);
            if merge {
                unhold(&mut st.wallet, job, std::slice::from_ref(&prepared.recipient_commitment));
                if let Some(j) = st.wallet.scan_mut().jobs.get_mut(&job) {
                    j.merge_ids.retain(|m| *m != expected.id);
                }
            }
        }
        Ok(o) if o.submitted().id != expected.id => {
            let id = &o.submitted().id;
            let scan = st.wallet.scan_mut();
            scan.pending.iter_mut().filter(|p| p.id == expected.id).for_each(|p| p.id.clone_from(id));
            scan.sent.iter_mut().filter(|p| p.id == expected.id).for_each(|p| p.id.clone_from(id));
            if let Some(j) = scan.jobs.get_mut(&job) {
                j.merge_ids.iter_mut().filter(|m| **m == expected.id).for_each(|m| m.clone_from(id));
            }
        }
        Ok(_) => {}
    }
    let result = outcome.map(|o| (o, prepared.recipient_commitment.clone()));
    if !merge {
        end_job(&mut st.wallet, job, &result);
    }
    // What matters is on disk since the save before the submission.
    let _ = st.save();
    result
}

/// Store how job `id` ended.
fn end_job(wallet: &mut Wallet, id: u64, result: &Result<(SubmitOutcome, String), WalletError>) {
    release_hold(wallet, id);
    let Some(j) = wallet.scan_mut().jobs.get_mut(&id) else { return };
    j.updated_unix = now_unix();
    match result {
        Ok((o, commitment)) => {
            j.status = if o.unconfirmed().is_some() { "unconfirmed" } else { "submitted" }.into();
            j.error = o.unconfirmed().map(str::to_string);
            j.payment_id = Some(o.submitted().id.clone());
            j.commitment = Some(commitment.clone());
        }
        Err(e) => {
            j.status = "failed".into();
            j.error = Some(e.to_string());
            j.payment_id = None;
            j.commitment = None;
            j.commitments.clear();
        }
    }
}

/// Change job `id` and save. A save that fails here loses nothing that was sent: what a job
/// hands to the node is saved in [`job_send`] first.
fn set_job(state: &Shared, id: u64, f: impl FnOnce(&mut JobRecord)) {
    let mut g = state.lock().unwrap();
    let st = &mut *g;
    if let Some(j) = st.wallet.scan_mut().jobs.get_mut(&id) {
        f(j);
        j.updated_unix = now_unix();
    }
    let _ = st.save();
}

/// Decide jobs from what the scan has seen since ([`Outcomes`]): a payment that went
/// out without the node's answer is `submitted` once mined, and a payment of either kind whose
/// window passed with its inputs unspent has `failed`. A submitted job keeps the height its
/// payment was mined at, for its confirmations.
fn settle_jobs(scan: &mut ScanState) {
    let outcomes = Outcomes::new(scan);
    let decided: Vec<(u64, Outcome)> = scan
        .jobs
        .iter()
        .filter(|(_, j)| matches!(j.status.as_str(), "unconfirmed" | "submitted"))
        .filter_map(|(id, j)| Some((*id, outcomes.of(j.payment_id.as_deref()?))))
        .collect();
    for (id, outcome) in decided {
        let Some(j) = scan.jobs.get_mut(&id) else { continue };
        let before = (j.status.clone(), j.mined_height);
        match outcome {
            Outcome::Mined(h) => {
                "submitted".clone_into(&mut j.status);
                j.error = None;
                j.mined_height = Some(h);
            }
            Outcome::Waiting => j.mined_height = None,
            Outcome::Expired => {
                "failed".clone_into(&mut j.status);
                j.error = Some("the payment was not mined within its window; its inputs are free again".into());
                j.mined_height = None;
            }
            Outcome::Unknown => {}
        }
        if (j.status.clone(), j.mined_height) != before {
            j.updated_unix = now_unix();
        }
    }
}

/// Prefix of the pending-send id a job locks its inputs under while it proves.
const JOB_TAG: &str = "job-";

/// Release the inputs of proofs a stopped server never finished: their locks were saved under
/// the job's tag and no process is left to lift them. Returns whether the wallet changed (the
/// caller saves it). Payments that were submitted have the node's id and stay, and so do the
/// reservations of jobs ([`WalletService::resume_jobs`] drops those of jobs it does not take up).
pub fn release_stopped_proofs(wallet: &mut Wallet) -> bool {
    let scan = wallet.scan_mut();
    let before = (scan.pending.len(), scan.sent.len());
    scan.pending.retain(|p| !p.id.starts_with(JOB_TAG) || is_hold(p));
    scan.sent.retain(|p| !p.id.starts_with(JOB_TAG));
    before != (scan.pending.len(), scan.sent.len())
}

/// What a repeated `transfer` must match: SHA3-256 (hex) over address, amount and fee.
fn request_digest(address: &str, amount: u64, fee: u64) -> String {
    use sha3::{Digest, Sha3_256};
    let mut h = Sha3_256::new();
    h.update(b"z0.wallet-rpc.transfer-request.v1");
    h.update(amount.to_be_bytes());
    h.update(fee.to_be_bytes());
    h.update(address.trim().as_bytes());
    hex::encode(h.finalize())
}

/// What a repeated `transfer_many` must match: SHA3-256 (hex) over the fee and every
/// destination's amount and address, in order.
fn request_digest_many(destinations: &[(String, u64)], fee: u64) -> String {
    use sha3::{Digest, Sha3_256};
    let mut h = Sha3_256::new();
    h.update(b"z0.wallet-rpc.transfer-many-request.v1");
    h.update(fee.to_be_bytes());
    h.update((destinations.len() as u64).to_be_bytes());
    for (address, amount) in destinations {
        let a = address.trim().as_bytes();
        h.update(amount.to_be_bytes());
        h.update((a.len() as u64).to_be_bytes());
        h.update(a);
    }
    hex::encode(h.finalize())
}

/// Merge `groups` (reserved for `job`), one [`job_send`] each on its own thread: each waits
/// for a free prover, so as many are proven at a time as the service has provers. Returns how
/// many were submitted. A group that lost a note to another payment in the meantime is left out.
fn job_merges(state: &Shared, pv: &Proving, job: u64, groups: Vec<Vec<Note>>, fee: u64) -> Result<usize, WalletError> {
    job_self_payments(state, pv, job, groups.into_iter().map(|g| (g, None)).collect(), fee)
}

/// [`job_merges`] for payments to the wallet itself: a group with an amount is a split (that
/// amount to the wallet, the rest as change), one without a merge.
fn job_self_payments(state: &Shared, pv: &Proving, job: u64, groups: Vec<(Vec<Note>, Option<u64>)>, fee: u64) -> Result<usize, WalletError> {
    let one = |i: usize, (g, split): &(Vec<Note>, Option<u64>)| -> Result<bool, WalletError> {
        let mut rpc = (pv.node)();
        let info = crate::node::node_info(rpc.as_mut())?;
        let req = {
            let st = state.lock().unwrap();
            match split {
                Some(amount) => SendRequest { recipient: st.wallet.capability().to_vec(), label: SPLIT_LABEL.into(), amount: *amount, fee },
                None => {
                    let floor = crate::send::fee_floor(&st.wallet, &info, g.len())?;
                    merge_request(&st.wallet, g, fee, floor)?
                }
            }
        };
        match job_send(state, rpc.as_mut(), pv, job, &format!("{JOB_TAG}{job}-merge-{i}"), req, vec![], Some(g.clone()), g.len(), SendOptions::default()) {
            Ok(_) => {
                set_job(state, job, |j| j.merges += 1);
                Ok(true)
            }
            Err(e) => {
                let st = state.lock().unwrap();
                let scan = &job_scan(&st.wallet, job);
                let taken = g.iter().any(|x| scan.notes.iter().find(|own| own.commitment == x.commitment).is_none_or(|own| !scan.is_spendable(own)));
                if taken {
                    Ok(false)
                } else {
                    Err(e)
                }
            }
        }
    };
    let one = &one;
    let results: Vec<Result<bool, WalletError>> = std::thread::scope(|s| {
        let threads: Vec<_> = groups.iter().enumerate().map(|(i, g)| s.spawn(move || one(i, g))).collect();
        threads.into_iter().map(|t| t.join().unwrap_or_else(|_| Err(WalletError::Format("a merge stopped unexpectedly".into())))).collect()
    });
    let mut n = 0;
    for r in results {
        n += usize::from(r?);
    }
    Ok(n)
}

/// The end of a consolidation job. A job stopped by a shutdown keeps its state, so that the
/// next start takes it up.
fn merges_done(state: &Shared, pv: &Proving, id: u64, r: Result<usize, WalletError>) {
    if r.is_err() && pv.cancel.load(Ordering::SeqCst) {
        return;
    }
    let mut g = state.lock().unwrap();
    let st = &mut *g;
    release_hold(&mut st.wallet, id);
    if let Some(j) = st.wallet.scan_mut().jobs.get_mut(&id) {
        j.updated_unix = now_unix();
        match r {
            Ok(_) => "submitted".clone_into(&mut j.status),
            Err(e) => {
                "failed".clone_into(&mut j.status);
                j.error = Some(e.to_string());
            }
        }
    }
    let _ = st.save();
}

/// Plan the merges of a consolidation and reserve their notes for `job`, under one lock.
/// `idle`: plan nothing while any merge of this wallet is on its way (the automatic pass).
fn plan_consolidation(state: &Shared, syncer: &Syncer, job: Option<u64>, many: usize, merge_inputs: usize, max_merges: usize, idle: bool) -> Result<Vec<Vec<Note>>, WalletError> {
    syncer.run(state)?;
    let mut g = state.lock().unwrap();
    let st = &mut *g;
    if idle && merges_in_flight(st.wallet.scan()) {
        return Ok(vec![]);
    }
    let groups = match job {
        Some(job) => plan_tidy(&job_scan(&st.wallet, job), many, merge_inputs, max_merges),
        None => plan_tidy(st.wallet.scan(), many, merge_inputs, max_merges),
    };
    if let Some(job) = job.filter(|_| !groups.is_empty()) {
        hold(&mut st.wallet, job, groups.iter().flatten().map(|n| n.commitment.clone()));
        st.save()?;
    }
    Ok(groups)
}

/// Wait while job `id` cannot pay `need` in `max_inputs` notes now but can once notes on their
/// way are spendable, until `until`. Returns as soon as the notes are there, or when waiting
/// cannot help; the payment then reports what is missing.
fn wait_for_notes(state: &Shared, pv: &Proving, id: u64, need: u64, max_inputs: usize, until: Instant) -> Result<(), WalletError> {
    loop {
        {
            let g = state.lock().unwrap();
            let scan = job_scan(&g.wallet, id);
            if select_inputs(&scan, need, max_inputs).is_ok() || !payable_soon(&scan, need, max_inputs) {
                return Ok(());
            }
        }
        if Instant::now() >= until {
            return Ok(());
        }
        if pv.cancel.load(Ordering::SeqCst) {
            return Err(WalletError::Format("cancelled".into()));
        }
        std::thread::sleep(pv.poll);
        pv.syncer.run(state)?;
    }
}

/// The job of a `transfer` or `register_address`: merge in rounds while the payment needs more
/// notes than one payment spends, then pay. A payment that waits only for notes on their way
/// (its change, deposits below the spend depth) stays `queued` until they are spendable. Everything it needs is in the job's record, so a
/// restarted server runs the same function. Several of these jobs run at the same time: each
/// plans with the notes no other job has reserved and reserves its own at once.
#[allow(clippy::while_immutable_condition)]
fn transfer_job(state: &Shared, pv: &Proving, id: u64) -> Result<(), WalletError> {
    let mut node = (pv.node)();
    let rpc = node.as_mut();
    let j = state.lock().unwrap().wallet.scan().jobs.get(&id).cloned().ok_or_else(|| WalletError::Format("unknown job".into()))?;
    let recipient = hex::decode(&j.recipient).map_err(|_| WalletError::Format("job record: recipient".into()))?;
    let tag = hex::decode(&j.tag).ok().and_then(|t| t.try_into().ok()).unwrap_or([0; 4]);
    let others = j.registrations.iter().map(|c| hex::decode(c).map_err(|_| WalletError::Format("job record: registrations".into()))).collect::<Result<Vec<_>, _>>()?;
    let opts = SendOptions { tag, register: j.kind == "register", others };
    let (amount, fee, mut max_inputs, auto_merge) = (j.amount, j.fee, (j.max_inputs as usize).max(1), j.auto_merge);
    // A payment to several recipients: the first one's request, the others besides it. Its
    // shapes have at most two inputs and up to eight outputs.
    let mut first_amount = amount;
    let mut more = Vec::new();
    let mut outputs = crate::send::OUTPUTS;
    if let Some((first, rest)) = j.destinations.split_first() {
        first_amount = first.amount;
        for d in rest {
            let recipient = hex::decode(&d.recipient).map_err(|_| WalletError::Format("job record: destinations".into()))?;
            let tag = hex::decode(&d.tag).ok().and_then(|t| t.try_into().ok()).unwrap_or([0; 4]);
            more.push(Payee { recipient, label: String::new(), amount: d.amount, tag });
        }
        if !more.is_empty() {
            max_inputs = max_inputs.min(2);
            outputs = 8;
        }
    }
    // With the fee floor of the largest payment allowed, so merges leave room for it.
    let info = crate::node::node_info(rpc)?;
    let floor = fee_floor_of_shape(&state.lock().unwrap().wallet, &info, max_inputs, outputs)?;
    let need = amount.saturating_add(fee).saturating_add(floor);
    let until = Instant::now() + pv.note_wait;
    // Too many notes for one payment: merge in rounds first, each waited for.
    let mut rounds = 0;
    while auto_merge {
        let depth = own_spend_depth(pv, rpc)?;
        pv.syncer.run(state)?;
        let groups = {
            let mut g = state.lock().unwrap();
            let st = &mut *g;
            if merges_pending(st.wallet.scan(), id, depth) {
                None
            } else {
                let scan = job_scan(&st.wallet, id);
                let plan = match plan_for_payment(&scan, need, max_inputs, MAX_MULTI_INPUTS.min(max_inputs.max(2))) {
                    Ok(p) => p,
                    // Short now, enough once notes on their way are spendable: wait for them.
                    Err(_) if Instant::now() < until && payable_soon(&scan, need, usize::MAX) => {
                        drop(g);
                        if pv.cancel.load(Ordering::SeqCst) {
                            return Err(WalletError::Format("cancelled".into()));
                        }
                        std::thread::sleep(pv.poll);
                        continue;
                    }
                    Err(_) => break, // insufficient: the payment itself reports it
                };
                if plan.groups.is_empty() {
                    // It fits: keep its notes until a prover is free for it.
                    if let Ok(notes) = select_inputs(&scan, need, max_inputs) {
                        hold(&mut st.wallet, id, notes.into_iter().map(|n| n.commitment));
                        st.save()?;
                    }
                    break;
                }
                rounds += 1;
                if rounds > MAX_ROUNDS {
                    let now = not_payable_yet(&scan, need, max_inputs).map_or(String::new(), |e| format!(" ({e})"));
                    return Err(WalletError::Format(format!("the payment still needs more than {max_inputs} notes after {MAX_ROUNDS} rounds of merges{now}")));
                }
                hold(&mut st.wallet, id, plan.groups.iter().flatten().map(|n| n.commitment.clone()));
                if let Some(j) = st.wallet.scan_mut().jobs.get_mut(&id) {
                    "consolidating".clone_into(&mut j.status);
                    j.merge_ids.clear();
                    j.updated_unix = now_unix();
                }
                st.save()?;
                Some(plan.groups)
            }
        };
        match groups {
            Some(groups) => drop(job_merges(state, pv, id, groups, 0)?),
            None => {
                if pv.cancel.load(Ordering::SeqCst) {
                    return Err(WalletError::Format("cancelled".into()));
                }
                std::thread::sleep(pv.poll);
            }
        }
    }
    wait_for_notes(state, pv, id, need, max_inputs, until)?;
    // Merging was declined: say what one payment can spend now instead of how many notes are
    // missing.
    if max_inputs > 1 && !auto_merge {
        pv.syncer.run(state)?;
        let g = state.lock().unwrap();
        if let Some(e) = not_payable_yet(g.wallet.scan(), need, max_inputs) {
            return Err(e);
        }
    }
    let req = SendRequest { recipient, label: String::new(), amount: first_amount, fee };
    job_send(state, rpc, pv, id, &format!("{JOB_TAG}{id}"), req, more, None, max_inputs, opts).map(drop)
}

/// What the API shows of a job: `sending` is still `proving` to the caller, and the payment
/// id is given once the node has the payment. `depth`: confirmations that count as safe.
fn job_view(id: u64, j: &JobRecord, scan: &ScanState, depth: u64) -> Value {
    let done = j.is_done();
    json!({
        "job": id,
        "status": if j.status == "sending" { "proving" } else { j.status.as_str() },
        "state": journal::state(j, scan, depth),
        "kind": j.kind,
        "request_id": j.request_id,
        "created_unix": j.created_unix,
        "confirmations": journal::confirmations(j, scan),
        "elapsed_seconds": if done { j.updated_unix.saturating_sub(j.created_unix) } else { now_unix().saturating_sub(j.created_unix) },
        "error": j.error,
        "payment_id": j.payment_id.as_ref().filter(|_| done),
        "commitment": j.commitment.as_ref().filter(|_| done),
        "amount": j.amount,
        "fee": j.fee,
        "merges": j.merges,
        "commitments": if done && !j.commitments.is_empty() { json!(j.commitments) } else { Value::Null },
    })
}

/// The note version an address's capability is for.
fn note_version_of(capability: &[u8], chain: [u8; 32]) -> Option<u16> {
    z0_relation::RecipientCapability::from_bytes(capability, chain).ok().map(|c| c.version())
}

/// Why an address of another note version cannot be paid. A version 2 address names its owner
/// by `SHA3-512` of the owner key; a version 3 note names the owner by the binding the payment
/// suite proves, which is computed from the key itself. The address does not carry the key.
fn not_payable(theirs: Option<u16>, ours: u16) -> String {
    let theirs = theirs.map_or("an unknown note version".to_string(), |v| format!("note version {v}"));
    format!("address: this address is for {theirs} and this network makes version {ours} notes; it cannot be converted, ask the recipient for a version {ours} address")
}

fn err(e: WalletError) -> String {
    e.to_string()
}

fn u64_param(p: &Value, k: &str) -> Result<Option<u64>, String> {
    match p.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| format!("{k} must be a non-negative integer (atoms)")),
    }
}

fn str_param<'a>(p: &'a Value, k: &str) -> Result<&'a str, String> {
    p.get(k).and_then(Value::as_str).ok_or_else(|| format!("missing {k}"))
}

impl WalletService {
    /// Serve `wallet` (saved at `path`). `keys` are the unsealed spending keys of a hot wallet
    /// (`None` for a watch-only wallet). `prove` is needed for `transfer`.
    pub fn new(wallet: Wallet, path: PathBuf, keys: Option<WalletKeys>, node: NodeFactory, prove: Option<ProveFn>) -> Self {
        // Job numbers in the wallet file are not given out again.
        let scan = wallet.scan();
        let next_job = scan.transfer_requests.values().map(|r| r.job).chain(scan.jobs.keys().copied()).max().unwrap_or(0) + 1;
        Self {
            state: Arc::new(Mutex::new(State { wallet: Tracked { wallet, changes: 0 }, path, keys: keys.map(Arc::new), saved: None })),
            syncer: Arc::new(Syncer::new(node.clone())),
            node,
            seats: prove.map(|prove| Arc::new(Seats::new(vec![Seat { prove, local: true }]))),
            next_job: Mutex::new(next_job),
            cancel: Arc::new(AtomicBool::new(false)),
            slot: ProverSlot::none(),
            poll: Duration::from_secs(15),
            own_spend_wait: 0,
            suite: z0_ledger::DEFAULT_PROOF_SUITE,
            suite_check: None,
            later: vec![],
            input_cap: MAX_MULTI_INPUTS,
            credit_depth: transfers::CREDIT_DEPTH,
            job_keep: REQUEST_ID_KEEP_SECS,
            note_wait: NOTE_WAIT,
            shapes: crate::ProverConfig::default().shapes(),
        }
    }

    /// The payment shapes the prover can prove ([`crate::ProverConfig::shapes`]); by default
    /// every shape the wallet builds.
    pub fn with_shapes(mut self, shapes: Vec<(usize, usize)>) -> Self {
        self.shapes = shapes;
        self
    }

    /// Let a transfer that cannot be paid now only because its notes are on their way (change
    /// and deposits below the spend depth) wait for them up to `wait` (default [`NOTE_WAIT`]);
    /// zero fails it at once.
    pub fn with_note_wait(mut self, wait: Duration) -> Self {
        self.note_wait = wait;
        self
    }

    /// Keep request ids and finished jobs for `secs` seconds (default
    /// [`REQUEST_ID_KEEP_SECS`]): a repeated request id is answered for that long.
    pub fn with_job_keep(mut self, secs: u64) -> Self {
        self.job_keep = secs;
        self
    }

    /// Call a transfer `safe` once it has `depth` confirmations while finality is off or
    /// stalled (0: only when final). Default [`transfers::CREDIT_DEPTH`].
    pub fn with_credit_depth(mut self, depth: u64) -> Self {
        self.credit_depth = depth;
        self
    }

    /// Prove at most `n` inputs at a time ([`crate::ProverConfig::max_inputs`]): a transfer that
    /// needs more notes merges them first with merges of at most `n` notes.
    pub fn with_input_cap(mut self, n: usize) -> Self {
        self.input_cap = n.max(1);
        self
    }

    /// Submit this service's proofs as payment suite `suite` (the payment-air prover: 2 or
    /// above) and run `check` against the node before each one ([`prover_from_config`]).
    pub fn with_suite(mut self, suite: u16, check: Option<SuiteCheck>) -> Self {
        self.suite = suite;
        self.suite_check = check;
        self
    }

    /// Also prove for the later payment suite `suite` with `seats`: before each proof the newest
    /// configured suite the node accepts in the next block is taken, so the server crosses a
    /// suite fork without a restart.
    pub fn with_later_suite(mut self, seats: Vec<Seat>, suite: u16, check: Option<SuiteCheck>) -> Self {
        if !seats.is_empty() {
            self.later.push((Arc::new(Seats::new(seats)), suite, check));
        }
        self
    }

    fn proving(&self) -> Option<Proving> {
        let seats = self.seats.clone()?;
        Some(Proving {
            slot: self.slot.clone(),
            seats,
            node: self.node.clone(),
            cancel: self.cancel.clone(),
            suite: self.suite,
            check: self.suite_check.clone(),
            later: self.later.clone(),
            poll: self.poll,
            own_spend_wait: self.own_spend_wait,
            syncer: self.syncer.clone(),
            note_wait: self.note_wait,
            shapes: self.shapes.clone(),
        })
    }

    /// Prove with `seats` (from [`provers_from_config`]): as many proofs at a time as there are
    /// seats, each on notes no other proof uses.
    pub fn with_provers(mut self, seats: Vec<Seat>) -> Self {
        if !seats.is_empty() {
            self.seats = Some(Arc::new(Seats::new(seats)));
        }
        self
    }

    /// Spend a merged note only once it has been in the chain for `secs` seconds (counted in
    /// blocks of the network's block time). A note is never spent before the wallet may spend
    /// it, which today is when its block is final; a longer time here adds to that.
    pub fn with_own_spend_wait(mut self, secs: u64) -> Self {
        self.own_spend_wait = secs;
        self
    }

    /// How often a job looks whether its merges are spendable (15 s).
    pub fn with_poll(mut self, poll: Duration) -> Self {
        self.poll = poll;
        self
    }

    /// Take `slot` (this machine's prover slot, [`crate::prover_slot`]) before each witness.
    pub fn with_slot(mut self, slot: ProverSlot) -> Self {
        self.slot = slot;
        self
    }

    /// List job `rec` (with the digest of its request when it has a request id) and save. A
    /// job the wallet file does not hold is not started. Ids and finished jobs older than the
    /// keeping time are dropped here.
    fn add_job(&self, st: &mut State, mut rec: JobRecord, digest: Option<String>) -> Result<u64, String> {
        let now = now_unix();
        let id = {
            let mut n = self.next_job.lock().unwrap();
            let id = *n;
            *n += 1;
            id
        };
        rec.created_unix = now;
        rec.updated_unix = now;
        let request_id = rec.request_id.clone();
        let scan = st.wallet.scan_mut();
        scan.transfer_requests.retain(|_, r| r.created_unix.saturating_add(self.job_keep) > now);
        scan.jobs.retain(|_, j| !matches!(j.status.as_str(), "submitted" | "failed") || j.updated_unix.saturating_add(self.job_keep) > now);
        if let (Some(rid), Some(digest)) = (&request_id, digest) {
            scan.transfer_requests.insert(rid.clone(), TransferRequest { digest, job: id, created_unix: now, status: "started".into(), payment_id: None, commitment: None, error: None });
        }
        scan.jobs.insert(id, rec);
        if let Err(e) = st.save() {
            let scan = st.wallet.scan_mut();
            scan.jobs.remove(&id);
            if let Some(rid) = &request_id {
                scan.transfer_requests.remove(rid);
            }
            return Err(err(e));
        }
        Ok(id)
    }

    /// Take up the jobs a stopped server left unfinished. Call once, after the prover is set
    /// and before serving. Locks of proofs that were stopped are released. A job that was
    /// handing its payment to the node becomes `unconfirmed` and is decided from the chain.
    /// Every other unfinished job has sent no payment: it runs again when its record changed
    /// less than `within_secs` ago and this server can prove, and fails otherwise. Returns the
    /// jobs taken up.
    pub fn resume_jobs(&self, within_secs: u64) -> Result<Vec<u64>, WalletError> {
        let now = now_unix();
        let mut again = Vec::new();
        {
            let mut g = self.state.lock().unwrap();
            let st = &mut *g;
            let can_prove = self.seats.is_some() && st.keys.is_some();
            let mut changed = release_stopped_proofs(&mut st.wallet);
            for (id, j) in st.wallet.scan_mut().jobs.iter_mut().filter(|(_, j)| !j.is_done()) {
                changed = true;
                if j.status == "sending" {
                    "unconfirmed".clone_into(&mut j.status);
                    j.error = Some("the wallet server stopped while it sent this payment".into());
                } else if !can_prove || j.kind.starts_with("auto-") || j.updated_unix.saturating_add(within_secs) <= now {
                    "failed".clone_into(&mut j.status);
                    j.error = Some("stopped by a restart of the wallet server; no payment was sent".into());
                } else {
                    "preparing".clone_into(&mut j.status);
                    j.resumed += 1;
                    again.push((*id, j.kind == "consolidate"));
                }
                j.updated_unix = now;
            }
            // Reservations live on with the jobs that are taken up.
            let keep: Vec<String> = again.iter().map(|(id, _)| hold_id(*id)).collect();
            let pending = &mut st.wallet.scan_mut().pending;
            let before = pending.len();
            pending.retain(|p| !is_hold(p) || keep.contains(&p.id));
            changed |= before != pending.len();
            if changed {
                st.save()?;
            }
        }
        self.reconcile();
        for (id, consolidate) in &again {
            if *consolidate {
                self.run_consolidate(*id);
            } else {
                self.run_transfer(*id);
            }
        }
        Ok(again.into_iter().map(|(id, _)| id).collect())
    }

    /// Ask the node about the payments that went out without its answer: one it holds in a
    /// block or in its mempool is `submitted` (in a block: with its height). A public node is
    /// not asked, it would learn the payment ids.
    fn reconcile(&self) {
        let ids: Vec<String> = {
            let st = self.state.lock().unwrap();
            st.wallet.scan().jobs.values().filter(|j| j.status == "unconfirmed").filter_map(|j| j.payment_id.clone()).collect()
        };
        if ids.is_empty() {
            return;
        }
        let mut rpc = (self.node)();
        if rpc.third_party() {
            return;
        }
        let known = journal::known_to_node(rpc.as_mut(), &ids);
        if known.is_empty() {
            return;
        }
        let mut g = self.state.lock().unwrap();
        let st = &mut *g;
        for j in st.wallet.scan_mut().jobs.values_mut().filter(|j| j.status == "unconfirmed") {
            let Some((_, height)) = known.iter().find(|(id, _)| j.payment_id.as_ref() == Some(id)) else { continue };
            "submitted".clone_into(&mut j.status);
            j.error = None;
            j.mined_height = *height;
            j.updated_unix = now_unix();
        }
        let _ = st.save();
    }

    /// `consolidate`: merge the smallest notes in the background when there are many.
    fn start_consolidate(&self, p: &Value) -> Result<Value, String> {
        if self.seats.is_none() {
            return Err("consolidation is disabled: no prover configured (--prover, --openvm-toml, --vmexe)".into());
        }
        let merge_inputs = (u64_param(p, "merge_inputs")?.unwrap_or(MAX_MULTI_INPUTS as u64) as usize).min(self.input_cap);
        let many = u64_param(p, "many")?.unwrap_or(crate::consolidate::DEFAULT_MANY_NOTES as u64) as usize;
        let max_merges = u64_param(p, "max_merges")?.unwrap_or(4) as usize;
        self.spending_chain()?;
        self.refresh()?;
        let (id, planned) = {
            let mut g = self.state.lock().unwrap();
            let planned = plan_tidy(g.wallet.scan(), many, merge_inputs, max_merges).len();
            if planned == 0 {
                return Ok(json!({"job": null, "status": "nothing to merge", "merges": 0}));
            }
            let rec = JobRecord { kind: "consolidate".into(), status: "consolidating".into(), many: many as u32, merge_inputs: merge_inputs as u32, max_merges: max_merges as u32, ..JobRecord::default() };
            (self.add_job(&mut g, rec, None)?, planned)
        };
        self.run_consolidate(id);
        Ok(json!({"job": id, "status": "consolidating", "merges": planned}))
    }

    /// Run consolidation job `id` in the background from its record.
    fn run_consolidate(&self, id: u64) {
        let Some(pv) = self.proving() else { return };
        let state = self.state.clone();
        std::thread::spawn(move || {
            set_job(&state, id, |j| "consolidating".clone_into(&mut j.status));
            let (many, merge_inputs, max_merges) = state.lock().unwrap().wallet.scan().jobs.get(&id).map_or((0, 0, 0), |j| (j.many as usize, j.merge_inputs as usize, (j.max_merges as usize).saturating_sub(j.merges as usize)));
            // Planned now, not when the job was asked for: other jobs may have used the notes.
            // A job taken up after a restart merges what is left of its count.
            let r = plan_consolidation(&state, &pv.syncer, Some(id), many, merge_inputs, max_merges, false).and_then(|groups| job_merges(&state, &pv, id, groups, 0));
            merges_done(&state, &pv, id, r);
        });
    }

    /// Merge small notes in the background from now on: every `every`, when the wallet holds
    /// more than `many` spendable notes, up to [`AUTO_MERGES`] merges of `merge_inputs` notes
    /// (as `consolidate`). A pass is skipped while merges are not final yet. A pass that a
    /// restart stops is not taken up again: the next pass plans anew.
    pub fn auto_consolidate(self: &Arc<Self>, many: usize, merge_inputs: usize, every: std::time::Duration) {
        let s = self.clone();
        std::thread::spawn(move || {
            while !s.cancel.load(Ordering::SeqCst) {
                std::thread::sleep(every);
                s.auto_pass(many, merge_inputs);
            }
        });
    }

    /// Keep at least `keep` notes of at least `min_note` atoms from now on: every `every`, while
    /// no job is unfinished and no merge or split is on its way, split the largest notes in two
    /// (as many at a time as the server has provers). A split costs the fee floor of a payment.
    /// Off unless the server is started with it.
    pub fn keep_notes(self: &Arc<Self>, keep: usize, min_note: u64, every: Duration) {
        let s = self.clone();
        std::thread::spawn(move || {
            while !s.cancel.load(Ordering::SeqCst) {
                std::thread::sleep(every);
                s.split_pass(keep, min_note);
            }
        });
    }

    /// One pass of [`Self::keep_notes`]. Returns the job it ran, if any.
    pub fn split_pass(&self, keep: usize, min_note: u64) -> Option<u64> {
        let pv = self.proving()?;
        self.spending_chain().ok()?;
        self.refresh().ok()?;
        let info = crate::node::node_info((self.node)().as_mut()).ok()?;
        let (id, plan) = {
            let mut g = self.state.lock().unwrap();
            let st = &mut *g;
            let scan = st.wallet.scan();
            if scan.jobs.values().any(|j| !j.is_done()) || merges_in_flight(scan) || splits_in_flight(scan) {
                return None;
            }
            let floor = crate::send::fee_floor(&st.wallet, &info, 1).ok()?;
            let plan = plan_splits(scan, keep, min_note, floor, pv.seats.all.len());
            if plan.is_empty() {
                return None;
            }
            let rec = JobRecord { kind: "auto-split".into(), status: "splitting".into(), ..JobRecord::default() };
            let id = self.add_job(st, rec, None).ok()?;
            hold(&mut st.wallet, id, plan.iter().map(|(n, _)| n.commitment.clone()));
            st.save().ok()?;
            (id, plan)
        };
        let r = job_self_payments(&self.state, &pv, id, plan.into_iter().map(|(n, amount)| (vec![n], Some(amount))).collect(), 0);
        merges_done(&self.state, &pv, id, r);
        Some(id)
    }

    /// Register this wallet's short address with its first incoming funds, checked every
    /// `every` ([`crate::send::auto_register_when_funded`]): a `register` job as
    /// `register_address` starts. Off unless the server is started with it.
    pub fn auto_register(self: &Arc<Self>, every: std::time::Duration) {
        let s = self.clone();
        std::thread::spawn(move || {
            while !s.cancel.load(Ordering::SeqCst) {
                s.register_pass();
                std::thread::sleep(every);
            }
        });
    }

    /// One pass of [`Self::auto_register`]. Returns the job it started, if any.
    pub fn register_pass(&self) -> Option<u64> {
        self.seats.as_ref()?;
        let mut rpc = (self.node)();
        self.spending_chain().ok()?;
        self.refresh().ok()?;
        let job = {
            let mut g = self.state.lock().unwrap();
            let busy = g.wallet.scan().jobs.values().any(|j| j.kind == "register" && !matches!(j.status.as_str(), "submitted" | "failed"));
            if busy {
                return None;
            }
            crate::send::auto_register_when_funded(&g.wallet, rpc.as_mut()).ok()??;
            let rec = JobRecord { kind: "register".into(), status: "preparing".into(), recipient: hex::encode(g.wallet.capability()), max_inputs: 1, ..JobRecord::default() };
            self.add_job(&mut g, rec, None).ok()?
        };
        self.run_transfer(job);
        Some(job)
    }

    /// One pass of [`Self::auto_consolidate`]. Returns the job it ran, if any.
    fn auto_pass(&self, many: usize, merge_inputs: usize) -> Option<u64> {
        let merge_inputs = merge_inputs.min(self.input_cap);
        let pv = self.proving()?;
        if plan_consolidation(&self.state, &self.syncer, None, many, merge_inputs, AUTO_MERGES, true).ok()?.is_empty() {
            return None;
        }
        let rec = JobRecord { kind: "auto-consolidate".into(), status: "consolidating".into(), ..JobRecord::default() };
        let id = self.add_job(&mut self.state.lock().unwrap(), rec, None).ok()?;
        let r = plan_consolidation(&self.state, &self.syncer, Some(id), many, merge_inputs, AUTO_MERGES, true).and_then(|groups| job_merges(&self.state, &pv, id, groups, 0));
        merges_done(&self.state, &pv, id, r);
        Some(id)
    }

    /// Stop running proofs (on shutdown).
    pub fn cancel_jobs(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    /// Sync now. Never called with the wallet locked.
    fn refresh(&self) -> Result<(), String> {
        self.syncer.run(&self.state).map_err(err)
    }

    /// Before a read: sync, unless a background sync keeps the wallet current.
    fn current(&self) -> Result<(), String> {
        if self.syncer.background.load(Ordering::SeqCst) {
            return Ok(());
        }
        self.refresh()
    }

    /// Sync every `every` from now on, and at once when asked ([`Self::sync_soon`]). Reads then
    /// answer from memory without waiting for the node.
    pub fn background_sync(self: &Arc<Self>, every: Duration) {
        self.syncer.background.store(true, Ordering::SeqCst);
        let s = self.clone();
        std::thread::spawn(move || {
            while !s.cancel.load(Ordering::SeqCst) {
                if s.syncer.run(&s.state).is_ok() {
                    s.reconcile();
                }
                s.syncer.wait(every);
            }
        });
    }

    /// Have the background sync run now instead of at its next tick.
    pub fn sync_soon(&self) {
        self.syncer.ask();
    }

    fn balances(st: &State) -> Value {
        let w = &st.wallet;
        let s = w.scan();
        let b = w.balance();
        let mut per: BTreeMap<u32, (u64, u64)> = BTreeMap::new();
        per.insert(0, (0, 0));
        for a in w.addresses() {
            per.insert(a.index, (0, 0));
        }
        for n in s.notes.iter().filter(|n| n.spent_height.is_none()) {
            per.entry(s.address_index(&n.commitment)).or_default().0 += n.amount;
        }
        for n in s.spendable_notes() {
            per.entry(s.address_index(&n.commitment)).or_default().1 += n.amount;
        }
        json!({
            "balance": b.total,
            "unlocked": b.spendable,
            "immature": b.immature,
            "confirming": b.confirming,
            "confirming_at": b.confirming_at,
            "pending_out": b.pending_out,
            // What one payment of up to 8 notes can spend now, and what is in merges not final yet.
            "payable_now": payable_now(s, MAX_MULTI_INPUTS),
            "merging": merging(s),
            "height": b.tip,
            "finalized_height": s.finalized,
            "watch_only": w.is_watch_only(),
            // By note role; founder and launch-reserve notes exist only under emission v2.
            "by_role": {
                "miner": b.miner,
                "development": b.development,
                "staking": b.staking,
                "founder": b.founder,
                "launch_reserve": b.launch_reserve,
                "received": b.received,
            },
            "per_subaddress": per.iter().map(|(i, (bal, un))| json!({"index": i, "balance": bal, "unlocked": un})).collect::<Vec<_>>(),
        })
    }

    fn start_transfer(&self, p: &Value) -> Result<Value, String> {
        if self.seats.is_none() {
            return Err("transfers are disabled: no prover configured (--prover, --openvm-toml, --vmexe)".into());
        }
        let amount = u64_param(p, "amount")?.ok_or("missing amount (atoms)")?;
        let fee = u64_param(p, "fee")?.unwrap_or(0);
        let max_inputs = u64_param(p, "max_inputs")?.unwrap_or(TRANSFER_INPUTS as u64) as usize;
        if !(1..=MAX_MULTI_INPUTS).contains(&max_inputs) {
            return Err(format!("max_inputs must be 1..={MAX_MULTI_INPUTS}"));
        }
        let max_inputs = max_inputs.min(self.input_cap);
        let auto_merge = p.get("consolidate").and_then(Value::as_bool).unwrap_or(true) && max_inputs > 1;
        let to = str_param(p, "address")?.to_string();
        let request_id = match p.get("request_id").filter(|v| !v.is_null()).or_else(|| p.get("idempotency_key")) {
            None | Some(Value::Null) => None,
            Some(v) => Some(v.as_str().filter(|s| (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic())).ok_or("request_id must be 1..=64 printable ASCII characters")?),
        };
        let digest = request_digest(&to, amount, fee);
        if let Some(seen) = request_id.and_then(|id| self.repeated(id, &digest).transpose()) {
            return seen;
        }
        let (chain, tagged) = self.spending_chain()?;
        let (recipient, tag) = self.payable_recipient(&to, chain, tagged)?;
        let rec = JobRecord {
            kind: "transfer".into(),
            status: "preparing".into(),
            request_id: request_id.map(str::to_string),
            recipient: hex::encode(&recipient),
            tag: hex::encode(tag),
            amount,
            fee,
            max_inputs: max_inputs as u32,
            auto_merge,
            ..JobRecord::default()
        };
        // Looked up again and stored under one lock: of two calls with one id, one starts.
        let job = {
            let mut g = self.state.lock().unwrap();
            if let Some(seen) = request_id.and_then(|id| self.repeated_in(&g.wallet, id, &digest).transpose()) {
                return seen;
            }
            // Not stored is not started: the caller may repeat the call.
            self.add_job(&mut g, rec, Some(digest))?
        };
        self.run_transfer(job);
        Ok(json!({"job": job, "status": "preparing"}))
    }

    /// The capability and subaddress tag of an address this wallet can pay, refused here, before
    /// a job exists, and not when the witness is built. A short address is looked up in the
    /// node's registry and checked against its handle (a note version 2 network has no
    /// registry: the address is refused).
    fn payable_recipient(&self, to: &str, chain: [u8; 32], tagged: bool) -> Result<(Vec<u8>, [u8; 4]), String> {
        let (recipient, tag) = if tagged && crate::address::short::is_short_address(to) {
            resolve_short_address((self.node)().as_mut(), chain, to).map_err(|e| format!("address: {e}"))?
        } else {
            (crate::address::decode(to, chain).map_err(|e| format!("address: {e}"))?, [0; 4])
        };
        let (theirs, ours) = (note_version_of(&recipient, chain), self.network_note_version());
        if theirs != Some(ours) {
            return Err(not_payable(theirs, ours));
        }
        Ok((recipient, tag))
    }

    /// `transfer_many`: one payment to 1..=7 destinations (`[{address, amount}]`), each an
    /// output of its own, with the change. It needs a prover whose keys have the batch shapes
    /// (payment suite 4); its notes are at most two. Request ids, the journal and the job
    /// states are those of `transfer`; the job lists the recipient outputs in `commitments`.
    fn start_transfer_many(&self, p: &Value) -> Result<Value, String> {
        if self.seats.is_none() {
            return Err("transfers are disabled: no prover configured (--prover, --openvm-toml, --vmexe)".into());
        }
        let list = p.get("destinations").and_then(Value::as_array).ok_or("missing destinations: [{address, amount}]")?;
        if list.is_empty() || list.len() > MAX_RECIPIENTS {
            return Err(format!("destinations must list 1..={MAX_RECIPIENTS} payments"));
        }
        let mut wanted = Vec::with_capacity(list.len());
        for d in list {
            let amount = u64_param(d, "amount")?.ok_or("missing amount (atoms) in a destination")?;
            if amount == 0 {
                return Err("every destination's amount must be above zero".into());
            }
            wanted.push((str_param(d, "address")?.to_string(), amount));
        }
        let fee = u64_param(p, "fee")?.unwrap_or(0);
        let total = wanted.iter().try_fold(0u64, |t, (_, a)| t.checked_add(*a)).ok_or("the amounts overflow")?;
        let max_inputs = u64_param(p, "max_inputs")?.unwrap_or(TRANSFER_INPUTS as u64) as usize;
        if !(1..=MAX_MULTI_INPUTS).contains(&max_inputs) {
            return Err(format!("max_inputs must be 1..={MAX_MULTI_INPUTS}"));
        }
        let max_inputs = max_inputs.min(self.input_cap);
        if wanted.len() > 1 && !self.shapes.iter().any(|&(_, o)| o > crate::send::OUTPUTS) {
            return Err("this prover's keys have no shape for several recipients: payments to several recipients need payment suite 4".into());
        }
        let auto_merge = p.get("consolidate").and_then(Value::as_bool).unwrap_or(true) && max_inputs > 1;
        let request_id = match p.get("request_id").filter(|v| !v.is_null()).or_else(|| p.get("idempotency_key")) {
            None | Some(Value::Null) => None,
            Some(v) => Some(v.as_str().filter(|s| (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic())).ok_or("request_id must be 1..=64 printable ASCII characters")?),
        };
        let digest = request_digest_many(&wanted, fee);
        if let Some(seen) = request_id.and_then(|id| self.repeated(id, &digest).transpose()) {
            return seen;
        }
        let (chain, tagged) = self.spending_chain()?;
        let mut destinations = Vec::with_capacity(wanted.len());
        for (k, (to, amount)) in wanted.iter().enumerate() {
            let (recipient, tag) = self.payable_recipient(to, chain, tagged).map_err(|e| format!("destination {k}: {e}"))?;
            destinations.push(JobDestination { recipient: hex::encode(recipient), tag: hex::encode(tag), amount: *amount });
        }
        let rec = JobRecord {
            kind: "transfer-many".into(),
            status: "preparing".into(),
            request_id: request_id.map(str::to_string),
            recipient: destinations[0].recipient.clone(),
            tag: destinations[0].tag.clone(),
            amount: total,
            fee,
            max_inputs: max_inputs as u32,
            auto_merge,
            destinations,
            ..JobRecord::default()
        };
        let job = {
            let mut g = self.state.lock().unwrap();
            if let Some(seen) = request_id.and_then(|id| self.repeated_in(&g.wallet, id, &digest).transpose()) {
                return seen;
            }
            self.add_job(&mut g, rec, Some(digest))?
        };
        self.run_transfer(job);
        Ok(json!({"job": job, "status": "preparing"}))
    }

    /// The answer to a `transfer` whose request id was used before (`None`: a new id).
    fn repeated(&self, id: &str, digest: &str) -> Result<Option<Value>, String> {
        let g = self.state.lock().unwrap();
        self.repeated_in(&g.wallet, id, digest)
    }

    fn repeated_in(&self, wallet: &Wallet, id: &str, digest: &str) -> Result<Option<Value>, String> {
        let Some(r) = wallet.scan().transfer_requests.get(id) else { return Ok(None) };
        if r.digest != digest {
            return Err("request_id was used for a transfer with another address, amount or fee".into());
        }
        let mut v = match wallet.scan().jobs.get(&r.job) {
            Some(j) => {
                let v = job_view(r.job, j, wallet.scan(), self.credit_depth);
                json!({"job": r.job, "status": v["status"], "state": v["state"], "payment_id": v["payment_id"], "commitment": v["commitment"], "commitments": v["commitments"], "error": v["error"]})
            }
            // A wallet file from before jobs were kept across restarts.
            None if r.status == "started" => {
                json!({"job": r.job, "status": "interrupted", "payment_id": null, "commitment": null, "error": "the wallet server restarted during this transfer; check get_transfers before paying again"})
            }
            None => json!({"job": r.job, "status": r.status, "payment_id": r.payment_id, "commitment": r.commitment, "error": r.error}),
        };
        v["repeated"] = json!(true);
        Ok(Some(v))
    }

    /// The wallet's chain id and whether it is a note version 3 wallet; refused for a
    /// watch-only wallet.
    fn spending_chain(&self) -> Result<([u8; 32], bool), String> {
        let st = self.state.lock().unwrap();
        if st.keys.is_none() {
            return Err("this is a watch-only wallet: it can never spend".into());
        }
        Ok((st.wallet.chain_id(), st.wallet.is_tagged()))
    }

    /// `register_address`: a payment to this wallet that registers its capability for the short
    /// address. Nothing to do (`job` null) when the network has no registry or the address is
    /// registered already.
    fn start_registration(&self, p: &Value) -> Result<Value, String> {
        if self.seats.is_none() {
            return Err("transfers are disabled: no prover configured (--prover, --openvm-toml, --vmexe)".into());
        }
        let fee = u64_param(p, "fee")?.unwrap_or(0);
        self.spending_chain()?;
        let reg = self.registration()?;
        let nothing = |status: &str| Ok(json!({"job": null, "status": status}));
        if reg["supported"] != true {
            return nothing("this network has no address registry");
        }
        if reg["registered"] == true {
            return nothing("already registered");
        }
        let job = {
            let mut g = self.state.lock().unwrap();
            let rec = JobRecord { kind: "register".into(), status: "preparing".into(), recipient: hex::encode(g.wallet.capability()), fee, max_inputs: 1, ..JobRecord::default() };
            self.add_job(&mut g, rec, None)?
        };
        self.run_transfer(job);
        Ok(json!({"job": job, "status": "preparing"}))
    }

    /// `register_addresses`: one payment that registers other wallets' addresses for their short
    /// form, each for the registry burn. Addresses registered already are left out.
    fn start_registrations(&self, p: &Value) -> Result<Value, String> {
        if self.seats.is_none() {
            return Err("transfers are disabled: no prover configured (--prover, --openvm-toml, --vmexe)".into());
        }
        let list = p.get("addresses").and_then(Value::as_array).ok_or("missing addresses")?;
        if list.is_empty() || list.len() > MAX_REGISTRATIONS {
            return Err(format!("addresses: 1 to {MAX_REGISTRATIONS} addresses"));
        }
        let fee = u64_param(p, "fee")?.unwrap_or(0);
        let (chain, _) = self.spending_chain()?;
        let nothing = |status: &str| Ok(json!({"job": null, "status": status, "registering": []}));
        if self.registration()?["supported"] != true {
            return nothing("this network has no address registry");
        }
        let (mut caps, mut registering) = (Vec::new(), Vec::new());
        for a in list {
            let a = a.as_str().ok_or("addresses: a list of addresses")?;
            let cap = crate::address_book::check_capability(a, chain).map_err(|e| format!("{a}: {e}"))?;
            let bytes = hex::decode(&cap).expect("canonical hex");
            match z0_relation::RecipientCapability::from_bytes(&bytes, chain) {
                Ok(c) if c.version() == z0_relation::TAGGED_CAPABILITY_VERSION => {}
                _ => return Err(format!("{a}: only version 3 addresses have a short form")),
            }
            if caps.contains(&cap) || self.registry_entry(a, Some((&bytes, chain))).and_then(|v| v["found"].as_bool()) != Some(false) {
                continue;
            }
            caps.push(cap);
            registering.push(a.to_string());
        }
        if caps.is_empty() {
            return nothing("already registered");
        }
        let job = {
            let mut g = self.state.lock().unwrap();
            let rec = JobRecord { kind: "register-others".into(), status: "preparing".into(), recipient: hex::encode(g.wallet.capability()), fee, max_inputs: 1, registrations: caps, ..JobRecord::default() };
            self.add_job(&mut g, rec, None)?
        };
        self.run_transfer(job);
        Ok(json!({"job": job, "status": "preparing", "registering": registering}))
    }

    /// `get_registration`: this wallet's short address and its state in the node's registry.
    fn registration(&self) -> Result<Value, String> {
        let mut rpc = (self.node)();
        let info = crate::node::node_info(rpc.as_mut()).map_err(err)?;
        let (short, chain, capability, burn) = {
            let st = self.state.lock().unwrap();
            (st.wallet.short_address(0), st.wallet.chain_id(), st.wallet.capability().to_vec(), crate::send::registry_burn(&st.wallet, &info).map_err(err)?)
        };
        let supported = short.is_some() && burn.is_some();
        let entry = match supported {
            true => rpc.call("resolveaddress", json!({"handle": hex::encode(z0_relation::registry_handle(&chain, &capability))})).map_err(err)?,
            false => Value::Null,
        };
        let registered = entry.get("found").and_then(Value::as_bool) == Some(true) && entry.get("capability").and_then(Value::as_str) == Some(hex::encode(&capability).as_str());
        Ok(json!({
            "supported": supported,
            "short_address": short,
            "registered": registered,
            "final": registered && entry.get("final").and_then(Value::as_bool) == Some(true),
            "height": if registered { entry.get("height").cloned().unwrap_or(Value::Null) } else { Value::Null },
            "burn": burn,
        }))
    }

    /// `get_reward_account`: the reward account of this wallet's address.
    fn reward_account(&self) -> Result<Value, String> {
        let mut rpc = (self.node)();
        let state = {
            let st = self.state.lock().unwrap();
            crate::rewards::reward_account(&st.wallet, rpc.as_mut()).map_err(err)?
        };
        let (supported, registered, a) = match state {
            RewardAccountState::Unsupported => (false, false, RewardAccount::default()),
            RewardAccountState::Unregistered => (true, false, RewardAccount::default()),
            RewardAccountState::Account(a) => (true, true, a),
        };
        Ok(json!({
            "supported": supported,
            "registered": registered,
            "maturity_blocks": a.maturity_blocks,
            "total": a.total,
            "claimable": a.claimable,
            "credits": a.credits.iter().map(|(h, atoms)| json!({"height": h, "atoms": atoms, "claimable_from": h.saturating_add(a.maturity_blocks)})).collect::<Vec<_>>(),
        }))
    }

    /// `claim_rewards`: ask the node to claim this wallet's reward account. Nothing to ask
    /// (`requested` false, the reason in `status`) without an account or credits.
    fn claim_rewards(&self) -> Result<Value, String> {
        let mut rpc = (self.node)();
        let st = self.state.lock().unwrap();
        let status = match crate::rewards::reward_account(&st.wallet, rpc.as_mut()).map_err(err)? {
            RewardAccountState::Unsupported => "this network has no reward accounts",
            RewardAccountState::Unregistered => "this wallet's address is not registered",
            RewardAccountState::Account(a) if a.credits.is_empty() => "the reward account is empty",
            RewardAccountState::Account(_) => {
                let claimable = crate::rewards::claim_rewards(&st.wallet, rpc.as_mut()).map_err(err)?;
                return Ok(json!({"requested": true, "claimable": claimable, "status": "requested"}));
            }
        };
        Ok(json!({"requested": false, "claimable": 0, "status": status}))
    }

    /// Run transfer job `id` in the background from its record.
    fn run_transfer(&self, id: u64) {
        let Some(pv) = self.proving() else { return };
        let state = self.state.clone();
        std::thread::spawn(move || {
            let Err(e) = transfer_job(&state, &pv, id) else { return };
            // A job stopped by a shutdown keeps its state, so that the next start takes it up.
            if pv.cancel.load(Ordering::SeqCst) {
                return;
            }
            let mut g = state.lock().unwrap();
            let st = &mut *g;
            end_job(&mut st.wallet, id, &Err(e));
            let _ = st.save();
        });
    }

    fn job_status(&self, p: &Value) -> Result<Value, String> {
        let id = u64_param(p, "job")?.ok_or("missing job")?;
        // Whether a payment sent without the node's answer was mined is read from the chain.
        let unconfirmed = self.state.lock().unwrap().wallet.scan().jobs.get(&id).is_some_and(|j| j.status == "unconfirmed");
        if unconfirmed {
            let _ = self.current();
            self.reconcile();
        }
        let g = self.state.lock().unwrap();
        let scan = g.wallet.scan();
        scan.jobs.get(&id).map(|j| job_view(id, j, scan, self.credit_depth)).ok_or_else(|| "unknown job".into())
    }

    /// `list_jobs`: the jobs the wallet file holds, oldest first, filtered by state, kind and
    /// the time of their last change.
    fn list_jobs(&self, p: &Value) -> Result<Value, String> {
        let state = p.get("state").and_then(Value::as_str);
        if let Some(s) = state.filter(|s| !journal::STATES.contains(s)) {
            return Err(format!("state must be one of {}, not {s}", journal::STATES.join(", ")));
        }
        let kind = p.get("kind").and_then(Value::as_str);
        let since = u64_param(p, "since")?.unwrap_or(0);
        let limit = u64_param(p, "limit")?.map_or(LIST_JOBS, |n| n as usize);
        let g = self.state.lock().unwrap();
        let scan = g.wallet.scan();
        let jobs: Vec<Value> = scan
            .jobs
            .iter()
            .filter(|(_, j)| j.updated_unix >= since && kind.is_none_or(|k| j.kind == k) && state.is_none_or(|s| journal::state(j, scan, self.credit_depth) == s))
            .take(limit)
            .map(|(id, j)| job_view(*id, j, scan, self.credit_depth))
            .collect();
        Ok(json!({"jobs": jobs, "height": scan.cursor().map_or(0, |c| c.height)}))
    }

    /// Handle one request.
    pub fn handle(&self, request: &Value) -> Value {
        let p = request.get("params").cloned().unwrap_or(json!({}));
        let r: Result<Value, String> = match request.get("method").and_then(Value::as_str).unwrap_or("") {
            "transfer" => self.start_transfer(&p),
            "transfer_many" => self.start_transfer_many(&p),
            "register_address" => self.start_registration(&p),
            "register_addresses" => self.start_registrations(&p),
            "get_registration" => self.registration(),
            "get_reward_account" => self.reward_account(),
            "claim_rewards" => self.claim_rewards(),
            "consolidate" => self.start_consolidate(&p),
            "get_transfer_status" => self.job_status(&p),
            "list_jobs" => self.list_jobs(&p),
            "validate_address" => self.validate_address(&p),
            "verify_payment" => (|| {
                let mut rpc = (self.node)();
                let v = payproof::verify(rpc.as_mut(), str_param(&p, "proof")?, p.get("address").and_then(Value::as_str)).map_err(err)?;
                Ok(v.to_json())
            })(),
            m => (|| {
                if m == "refresh" {
                    self.refresh()?;
                } else if matches!(m, "get_height" | "get_balance" | "get_transfers") {
                    self.current()?;
                }
                let mut guard = self.state.lock().unwrap();
                self.locked(&mut guard, m, &p)
            })(),
        };
        match r {
            Ok(v) => json!({"result": v}),
            Err(e) => json!({"error": e}),
        }
    }

    fn locked(&self, st: &mut State, method: &str, p: &Value) -> Result<Value, String> {
        match method {
            "refresh" => Ok(json!({"height": st.wallet.balance().tip})),
            "get_height" => {
                let (synced, error) = self.syncer.last();
                Ok(json!({"height": st.wallet.balance().tip, "finalized_height": st.wallet.scan().finalized, "synced_unix": synced, "sync_error": error}))
            }
            "get_balance" => Ok(Self::balances(st)),
            "get_address" => {
                let state = self.short_state(&st.wallet);
                Ok(json!({
                    "index": 0,
                    "address": st.wallet.address(),
                    "long_address": st.wallet.address(),
                    "short_address": st.wallet.short_address(0),
                    "short_state": state.map(ShortState::as_str),
                    "short_registered": state.is_some_and(ShortState::registered),
                    "short_usable": state == Some(ShortState::Usable),
                }))
            }
            "new_address" => self.new_address(st, p),
            "getnewaddress" => self.new_address(st, p),
            "list_addresses" => {
                let bal = Self::balances(st);
                let of = |i: u32| bal["per_subaddress"].as_array().and_then(|a| a.iter().find(|x| x["index"] == i)).map_or(json!(0), |x| x["balance"].clone());
                let mut list = vec![json!({"index": 0, "address": st.wallet.address(), "label": "primary", "balance": of(0)})];
                for a in st.wallet.addresses() {
                    list.push(json!({"index": a.index, "address": st.wallet.address_of(a.index), "label": a.label, "balance": of(a.index)}));
                }
                Ok(json!({"addresses": list}))
            }
            "get_transfers" => {
                let flag = |k: &str| p.get(k).and_then(Value::as_bool).unwrap_or(true);
                let min = u64_param(p, "min_height")?.unwrap_or(0);
                let sub = u64_param(p, "subaddress")?;
                let list: Vec<Value> = transfers::list_at_depth(&st.wallet, flag("in"), flag("out"), min, self.credit_depth)
                    .iter()
                    .filter(|t| sub.is_none_or(|s| t.direction == transfers::Direction::In && u64::from(t.address_index) == s))
                    .map(transfers::Transfer::to_json)
                    .collect();
                Ok(json!({"transfers": list, "height": st.wallet.balance().tip, "finalized_height": st.wallet.scan().finalized, "credit_depth": self.credit_depth}))
            }
            "prove_payment" => {
                let key = p.get("commitment").or_else(|| p.get("id")).and_then(Value::as_str).ok_or("give commitment or id")?;
                let proof = if st.wallet.scan().notes.iter().any(|n| n.commitment == key.to_ascii_lowercase()) {
                    payproof::prove_received(&st.wallet, key)
                } else {
                    let mut rpc = (self.node)();
                    payproof::prove_sent(&st.wallet, rpc.as_mut(), key)
                };
                Ok(json!({"proof": proof.map_err(err)?}))
            }
            _ => Err("unknown method".into()),
        }
    }

    /// `new_address`: derive the next subaddress. A version 3 subaddress is the short address
    /// with a tag, payable only once the wallet's short address is usable.
    fn new_address(&self, st: &mut State, p: &Value) -> Result<Value, String> {
        let tagged = st.wallet.is_tagged();
        let usable = !tagged || self.short_state(&st.wallet) == Some(ShortState::Usable);
        if !usable && p.get("require_registered").and_then(Value::as_bool) == Some(true) {
            return Err(NOT_USABLE.into());
        }
        let label = p.get("label").and_then(Value::as_str).unwrap_or("");
        let e = st.wallet.new_address(st.keys.as_deref(), label).map_err(err)?;
        st.save().map_err(err)?;
        let address = st.wallet.address_of(e.index);
        let long = if tagged { Some(st.wallet.address()) } else { address.clone() };
        Ok(json!({
            "index": e.index,
            "address": address,
            "long_address": long,
            "short_address": if tagged { address.clone() } else { None },
            "usable": usable,
            "warning": (!usable).then_some(NOT_USABLE),
            "label": e.label,
        }))
    }

    /// The state of `wallet`'s short address in the node's registry (`None`: the node did not
    /// say).
    fn short_state(&self, wallet: &Wallet) -> Option<ShortState> {
        short_address_state(wallet, (self.node)().as_mut()).ok()
    }

    /// Query the registry by short address or by the handle of a version 3 capability.
    fn registry_entry(&self, address: &str, capability: Option<(&[u8], [u8; 32])>) -> Option<Value> {
        let params = match capability {
            None => json!({"address": address}),
            Some((cap, chain)) => json!({"handle": hex::encode(z0_relation::registry_handle(&chain, cap))}),
        };
        (self.node)().call("resolveaddress", params).ok()
    }

    /// The note version of the network: the node's, else the one the rules of the wallet's
    /// network fix, else the wallet's own.
    fn network_note_version(&self) -> u16 {
        if let Ok(info) = crate::node::node_info((self.node)().as_mut()) {
            return info.note_version;
        }
        let st = self.state.lock().unwrap();
        match (crate::node::mainnet_rules(st.wallet.network()), st.wallet.is_tagged()) {
            (true, _) => crate::node::MAIN_NOTE_VERSION,
            (false, true) => 3,
            (false, false) => 2,
        }
    }

    fn validate_address(&self, p: &Value) -> Result<Value, String> {
        let text = str_param(p, "address")?;
        let ours = self.network_note_version();
        let chain = self.state.lock().unwrap().wallet.chain_id();
        let entry = match crate::address::short::is_short_address(text) {
            true => self.registry_entry(text, None),
            false => crate::address::decode(text, chain).ok().filter(|c| note_version_of(c, chain) == Some(3)).and_then(|c| self.registry_entry(text, Some((c.as_slice(), chain)))),
        }.unwrap_or(Value::Null);
        let st = self.state.lock().unwrap();
        let registered = entry["found"].as_bool();
        if st.wallet.is_tagged() && crate::address::short::is_short_address(text) {
            return Ok(match crate::address::short::ShortAddress::decode(text, &st.wallet.chain_id()) {
                Ok(short) => {
                    let own = short.matches(&st.wallet.chain_id(), st.wallet.capability()).then(|| match short.tag {
                        None => Some(0),
                        Some(tag) => st.wallet.addresses().iter().map(|a| a.index).find(|i| st.wallet.tag_of(*i) == Some(tag)),
                    });
                    let error = if ours != 3 {
                        Some(not_payable(Some(3), ours))
                    } else {
                        match registered {
                            Some(true) => crate::send::short_recipient_from_entry(&short, chain, text, &entry).err().map(|e| e.to_string()),
                            Some(false) => Some("this short address is not registered on this chain: ask for the long address".into()),
                            None => Some("could not check the short address registry: retry validation".into()),
                        }
                    };
                    let mut v = json!({"valid": true, "form": "short", "registered": registered, "network": st.wallet.network(), "fingerprint": crate::address::short_form(text), "subaddress": own.flatten(), "note_version": 3, "payable": error.is_none()});
                    if let Some(reason) = error {
                        v["error"] = json!(reason);
                    }
                    v
                }
                Err(e) => json!({"valid": false, "error": e.to_string()}),
            });
        }
        Ok(match crate::address::decode(text, st.wallet.chain_id()) {
            Ok(cap) => {
                let own = std::iter::once(0u32).chain(st.wallet.addresses().iter().map(|a| a.index)).find(|i| st.wallet.address_capability(*i).as_deref() == Some(cap.as_slice()));
                // Well formed is not payable: a note is made for the network's note version only.
                let theirs = note_version_of(&cap, st.wallet.chain_id());
                let mut v = json!({"valid": true, "form": "long", "registered": registered, "network": st.wallet.network(), "fingerprint": crate::fingerprint(&cap), "subaddress": own, "note_version": theirs, "payable": theirs == Some(ours)});
                if theirs != Some(ours) {
                    v["error"] = json!(not_payable(theirs, ours));
                }
                v
            }
            Err(e) => json!({"valid": false, "error": e.to_string()}),
        })
    }
}

/// Why a version 3 subaddress is not payable yet.
const NOT_USABLE: &str = "this wallet's short address is not usable yet: register it (register_address) and wait until it is final, the long address works meanwhile";

pub(crate) fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Constant-time compare (over SHA3-256 digests, so lengths do not leak either).
fn token_matches(given: &str, expected: &str) -> bool {
    use sha3::{Digest, Sha3_256};
    use subtle::ConstantTimeEq;
    let (a, b) = (Sha3_256::digest(given.as_bytes()), Sha3_256::digest(expected.as_bytes()));
    a.as_slice().ct_eq(b.as_slice()).into()
}

/// Requests served at the same time.
const SERVE_THREADS: usize = 8;

/// Serve `service` on `addr` (use 127.0.0.1) until the process exits. Requests must carry
/// `Authorization: Bearer <token>`; bodies above 1 MiB are refused. Requests are answered on
/// [`SERVE_THREADS`] threads, so a slow one (a sync asked for with `refresh`) holds up no other.
pub fn serve(service: Arc<WalletService>, addr: &str, token: &str) -> std::io::Result<()> {
    let server = Arc::new(tiny_http::Server::http(addr).map_err(std::io::Error::other)?);
    let expected = Arc::new(format!("Bearer {token}"));
    let workers: Vec<_> = (0..SERVE_THREADS)
        .map(|_| {
            let (server, service, expected) = (server.clone(), service.clone(), expected.clone());
            std::thread::spawn(move || answer(&server, &service, &expected))
        })
        .collect();
    for w in workers {
        let _ = w.join();
    }
    Ok(())
}

fn answer(server: &tiny_http::Server, service: &WalletService, expected: &str) {
    for mut req in server.incoming_requests() {
        let authed = req.headers().iter().any(|h| h.field.equiv("Authorization") && token_matches(h.value.as_str(), expected));
        let response = if !authed {
            json!({"error": "unauthorized"})
        } else if req.body_length().unwrap_or(0) > 1 << 20 {
            json!({"error": "request too large"})
        } else {
            let mut body = Vec::new();
            match std::io::Read::read_to_end(&mut std::io::Read::take(req.as_reader(), 1 << 20), &mut body).ok().and_then(|_| serde_json::from_slice::<Value>(&body).ok()) {
                Some(r) => service.handle(&r),
                None => json!({"error": "bad request"}),
            }
        };
        let status = if response.get("error") == Some(&json!("unauthorized")) { 401 } else { 200 };
        let header = tiny_http::Header::from_bytes("Content-Type", "application/json").expect("static header");
        let _ = req.respond(tiny_http::Response::from_string(response.to_string()).with_status_code(status).with_header(header));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::SentPayment;

    /// A node that cannot be reached.
    struct Down;
    impl NodeRpc for Down {
        fn call(&mut self, _: &str, _: Value) -> Result<Value, WalletError> {
            Err(WalletError::Node("cannot reach node".into()))
        }
    }

    fn service(wallet: Wallet, path: &std::path::Path, proofs: Arc<std::sync::atomic::AtomicUsize>) -> WalletService {
        let keys = wallet.unlock(b"correct horse battery").unwrap();
        let prove: ProveFn = Arc::new(move |_, _| {
            proofs.fetch_add(1, Ordering::SeqCst);
            Err(WalletError::Format("no prover in this test".into()))
        });
        WalletService::new(wallet, path.to_path_buf(), Some(keys), Arc::new(|| Box::new(Down) as Box<dyn NodeRpc>), Some(prove))
    }

    fn jobs(s: &WalletService) -> usize {
        s.state.lock().unwrap().wallet.scan().jobs.len()
    }

    fn wait_done(s: &WalletService, job: u64) -> Value {
        for _ in 0..500 {
            let v = s.handle(&json!({"method": "get_transfer_status", "params": {"job": job}}));
            if v["result"]["status"] != "preparing" && v["result"]["status"] != "proving" {
                return v["result"].clone();
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("job {job} did not end");
    }

    #[test]
    fn transfer_many_checks_its_destinations_and_keeps_its_request_id() {
        let d = std::env::temp_dir().join(format!("z0wallet-rpc-many-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join("w.json");
        let wallet = Wallet::create("z0-dev", b"correct horse battery", crate::KdfParams::insecure_for_tests()).unwrap();
        wallet.save(&path).unwrap();
        let address = wallet.address();
        let s = service(wallet, &path, Arc::new(std::sync::atomic::AtomicUsize::new(0)));
        let many = |s: &WalletService, id: Option<&str>, amounts: &[u64]| {
            let destinations: Vec<Value> = amounts.iter().map(|a| json!({"address": address, "amount": a})).collect();
            s.handle(&json!({"method": "transfer_many", "params": {"destinations": destinations, "fee": 10, "request_id": id}}))
        };
        let error = |v: Value| v["error"].as_str().unwrap_or_default().to_string();
        assert!(error(many(&s, None, &[])).contains("1..=7"));
        assert!(error(many(&s, None, &[1; 8])).contains("1..=7"));
        assert!(error(many(&s, None, &[5, 0])).contains("above zero"));
        assert!(error(s.handle(&json!({"method": "transfer_many", "params": {"destinations": [{"amount": 5}]}}))).contains("address"));
        assert!(error(s.handle(&json!({"method": "transfer_many", "params": {}}))).contains("destinations"));
        assert_eq!(jobs(&s), 0);

        let first = many(&s, Some("batch-1"), &[100, 200, 300]);
        assert_eq!((first["result"]["job"].as_u64(), first["result"]["status"].as_str()), (Some(1), Some("preparing")), "{first}");
        {
            let st = s.state.lock().unwrap();
            let j = &st.wallet.scan().jobs[&1];
            assert_eq!((j.kind.as_str(), j.amount, j.fee, j.destinations.len()), ("transfer-many", 600, 10, 3));
            assert_eq!(j.destinations.iter().map(|x| x.amount).collect::<Vec<_>>(), [100, 200, 300]);
            assert_eq!(j.recipient, j.destinations[0].recipient);
        }
        let again = many(&s, Some("batch-1"), &[100, 200, 300]);
        assert_eq!((again["result"]["job"].as_u64(), again["result"]["repeated"].as_bool()), (Some(1), Some(true)), "{again}");
        // The id covers every destination, in order.
        assert!(error(many(&s, Some("batch-1"), &[100, 300, 200])).contains("another address, amount or fee"));
        assert!(error(many(&s, Some("batch-1"), &[100, 200])).contains("another address, amount or fee"));
        assert_eq!(jobs(&s), 1);
        // Here the job fails (no node), and its record keeps no outputs.
        let done = wait_done(&s, 1);
        assert_eq!((done["status"].as_str(), done["kind"].as_str(), &done["commitments"]), (Some("failed"), Some("transfer-many"), &Value::Null), "{done}");
        drop(s);

        // A prover whose keys have no batch shape takes one destination only.
        let wallet = Wallet::open(&path, b"correct horse battery").unwrap();
        let s = service(wallet, &path, Arc::new(std::sync::atomic::AtomicUsize::new(0))).with_shapes([1, 2, 3, 4, 6, 8].iter().map(|&i| (i, 2)).collect());
        assert!(error(many(&s, None, &[100, 200])).contains("payment suite 4"));
        assert_eq!(many(&s, None, &[100])["result"]["status"], "preparing");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_repeated_transfer_under_one_request_id_starts_nothing() {
        let d = std::env::temp_dir().join(format!("z0wallet-rpc-idem-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join("w.json");
        let wallet = Wallet::create("z0-dev", b"correct horse battery", crate::KdfParams::insecure_for_tests()).unwrap();
        wallet.save(&path).unwrap();
        let address = wallet.address();
        let proofs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let s = service(wallet, &path, proofs.clone());
        let transfer = |s: &WalletService, id: Option<&str>, amount: u64| s.handle(&json!({"method": "transfer", "params": {"address": address, "amount": amount, "request_id": id}}));

        // The first call starts job 1; the repeat answers for job 1 and starts nothing.
        let first = transfer(&s, Some("payout-7"), 500);
        assert_eq!((first["result"]["job"].as_u64(), first["result"]["status"].as_str()), (Some(1), Some("preparing")), "{first}");
        assert!(first["result"].get("repeated").is_none());
        let again = transfer(&s, Some("payout-7"), 500);
        assert_eq!((again["result"]["job"].as_u64(), again["result"]["repeated"].as_bool()), (Some(1), Some(true)), "{again}");
        assert_eq!(jobs(&s), 1);
        // Here the job fails (no node). The repeat reports that failure; it does not try again.
        assert_eq!(wait_done(&s, 1)["status"], "failed");
        let again = transfer(&s, Some("payout-7"), 500);
        assert_eq!((again["result"]["job"].as_u64(), again["result"]["status"].as_str(), again["result"]["repeated"].as_bool()), (Some(1), Some("failed"), Some(true)), "{again}");
        assert!(again["result"]["error"].as_str().unwrap().contains("cannot reach"));
        assert_eq!(jobs(&s), 1);
        // The id belongs to that transfer: other parameters are refused, bad ids too.
        assert!(transfer(&s, Some("payout-7"), 501)["error"].as_str().unwrap().contains("another address, amount or fee"));
        assert!(transfer(&s, Some(""), 500)["error"].as_str().unwrap().contains("request_id"));
        assert!(transfer(&s, Some("two words"), 500)["error"].as_str().unwrap().contains("request_id"));
        // Without an id, and under a new id, a call starts a job as before.
        assert_eq!(transfer(&s, None, 500)["result"]["job"].as_u64(), Some(2));
        assert_eq!(transfer(&s, Some("payout-8"), 500)["result"]["job"].as_u64(), Some(3));
        wait_done(&s, 2);
        wait_done(&s, 3);
        drop(s);

        // After a restart the wallet file still knows the ids.
        let mut wallet = Wallet::open(&path, b"correct horse battery").unwrap();
        assert_eq!(wallet.scan().transfer_requests.len(), 2);
        // One transfer that was under way when the server stopped.
        let digest = request_digest(&address, 900, 0);
        wallet.scan_mut().transfer_requests.insert("payout-9".into(), TransferRequest { digest, job: 9, created_unix: now_unix(), status: "started".into(), payment_id: None, commitment: None, error: None });
        // And one whose outcome was stored with its payment.
        let digest = request_digest(&address, 700, 0);
        let done = TransferRequest { digest, job: 5, created_unix: now_unix(), status: "submitted".into(), payment_id: Some("ab".repeat(64)), commitment: Some("cd".repeat(64)), error: None };
        wallet.scan_mut().transfer_requests.insert("payout-5".into(), done);
        wallet.save(&path).unwrap();
        let s = service(Wallet::open(&path, b"correct horse battery").unwrap(), &path, proofs.clone());
        let again = transfer(&s, Some("payout-7"), 500);
        assert_eq!((again["result"]["job"].as_u64(), again["result"]["status"].as_str(), again["result"]["repeated"].as_bool()), (Some(1), Some("failed"), Some(true)), "{again}");
        let paid = transfer(&s, Some("payout-5"), 700);
        assert_eq!((paid["result"]["status"].as_str(), paid["result"]["payment_id"].as_str()), (Some("submitted"), Some("ab".repeat(64).as_str())), "{paid}");
        let cut = transfer(&s, Some("payout-9"), 900);
        assert_eq!((cut["result"]["job"].as_u64(), cut["result"]["status"].as_str()), (Some(9), Some("interrupted")), "{cut}");
        assert_eq!(jobs(&s), 3, "no repeat started a job");
        // New jobs are numbered after the stored ones.
        assert_eq!(transfer(&s, Some("payout-10"), 500)["result"]["job"].as_u64(), Some(10));
        wait_done(&s, 10);
        assert_eq!(proofs.load(Ordering::SeqCst), 0);

        // Ids older than the keeping time are dropped when a new one is stored.
        {
            let mut g = s.state.lock().unwrap();
            g.wallet.scan_mut().transfer_requests.get_mut("payout-5").unwrap().created_unix = now_unix() - REQUEST_ID_KEEP_SECS - 1;
        }
        wait_done(&s, transfer(&s, Some("payout-11"), 500)["result"]["job"].as_u64().unwrap());
        let g = s.state.lock().unwrap();
        assert!(!g.wallet.scan().transfer_requests.contains_key("payout-5") && g.wallet.scan().transfer_requests.contains_key("payout-7"));
        drop(g);
        std::fs::remove_dir_all(&d).ok();
    }

    fn pending(id: &str, inputs: &[&str]) -> crate::scan::PendingSpend {
        crate::scan::PendingSpend {
            id: id.into(),
            inputs: inputs.iter().map(|c| c.to_string()).collect(),
            nullifiers: vec![],
            outputs: vec![],
            amount: 5,
            fee: 0,
            change: 0,
            to: String::new(),
            reference_height: 10,
            valid_until_height: 250,
            created_unix: 1,
            mined_height: None,
            registration: false,
        }
    }

    fn sent(id: &str) -> crate::scan::SentPayment {
        crate::scan::SentPayment { id: id.into(), commitment: "cc".into(), opening: String::new(), recipient: String::new(), to: String::new(), amount: 5, fee: 0, inputs: vec![], change_outputs: vec![], created_unix: 1 }
    }

    /// A server stopped during a proof leaves the lock on the proof's inputs in the wallet
    /// file. The next start lifts it; a payment that reached the node keeps its lock.
    #[test]
    fn locks_of_a_stopped_proof_are_released_at_start() {
        let mut wallet = Wallet::create("z0-dev", b"correct horse battery", crate::KdfParams::insecure_for_tests()).unwrap();
        let paid = "ab".repeat(64);
        wallet.scan_mut().pending = vec![pending("job-3", &["n1", "n2"]), pending(&paid, &["n3"]), pending("job-4-merge-0", &["n4"])];
        wallet.scan_mut().sent = vec![sent("job-3"), sent(&paid)];
        assert!(release_stopped_proofs(&mut wallet));
        assert_eq!(wallet.scan().pending.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(), [paid.as_str()]);
        assert_eq!(wallet.scan().sent.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(), [paid.as_str()]);
        assert!(!release_stopped_proofs(&mut wallet), "nothing left to release");
    }

    fn note(commitment: &str, spent: Option<u64>) -> Note {
        Note {
            commitment: commitment.into(),
            height: 5,
            block_id: String::new(),
            index: 0,
            role: crate::scan::NoteRole::Payment,
            amount: 5,
            serial: String::new(),
            blinding: String::new(),
            spent_height: spent,
            opening: Some(String::new()),
            key: None,
        }
    }

    fn job(status: &str, updated_unix: u64, request_id: &str) -> JobRecord {
        JobRecord {
            kind: "transfer".into(),
            status: status.into(),
            created_unix: updated_unix,
            updated_unix,
            request_id: Some(request_id.into()),
            recipient: "00".into(),
            amount: 900,
            max_inputs: 1,
            ..JobRecord::default()
        }
    }

    /// A restarted server knows the jobs of the server before it: it answers for the finished
    /// ones, runs again those that had sent nothing, fails those too old to run again, and
    /// leaves a payment that was being sent to the chain to decide. No request id starts a
    /// second job.
    #[test]
    fn a_restarted_server_answers_for_and_takes_up_the_jobs_before_it() {
        let d = std::env::temp_dir().join(format!("z0wallet-rpc-jobs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join("w.json");
        let wallet = Wallet::create("z0-dev", b"correct horse battery", crate::KdfParams::insecure_for_tests()).unwrap();
        wallet.save(&path).unwrap();
        let address = wallet.address();
        let proofs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let s = service(wallet, &path, proofs.clone());
        let transfer = |s: &WalletService, id: &str, amount: u64| s.handle(&json!({"method": "transfer", "params": {"address": address, "amount": amount, "request_id": id}}));
        let status = |s: &WalletService, job: u64| s.handle(&json!({"method": "get_transfer_status", "params": {"job": job}}));
        assert_eq!(transfer(&s, "payout-1", 500)["result"]["job"].as_u64(), Some(1));
        assert_eq!(wait_done(&s, 1)["status"], "failed");
        drop(s);

        // The wallet file as a server stopped at four points leaves it.
        let now = now_unix();
        let paid = "ab".repeat(64);
        let mut wallet = Wallet::open(&path, b"correct horse battery").unwrap();
        {
            let scan = wallet.scan_mut();
            // Job 7 was proving: its inputs are locked under its tag, nothing was sent.
            scan.jobs.insert(7, job("proving", now, "payout-7"));
            scan.pending.push(pending("job-7", &["n7"]));
            // Job 8 had recorded its payment and was handing it to the node.
            scan.jobs.insert(8, JobRecord { payment_id: Some(paid.clone()), commitment: Some("cc".into()), ..job("sending", now, "payout-8") });
            scan.pending.push(pending(&paid, &["n8"]));
            scan.sent.push(SentPayment { inputs: vec!["n8".into()], ..sent(&paid) });
            scan.notes.push(note("n8", None));
            // Job 9 was proving when the server stopped hours ago.
            scan.jobs.insert(9, job("proving", now - 7200, "payout-9"));
            // Job 10 was merging for the automatic consolidation.
            scan.jobs.insert(10, JobRecord { kind: "auto-consolidate".into(), request_id: None, ..job("consolidating", now, "") });
            for (id, job) in [("payout-7", 7), ("payout-8", 8), ("payout-9", 9)] {
                scan.transfer_requests.insert(id.into(), TransferRequest { digest: request_digest(&address, 900, 0), job, created_unix: now, status: "started".into(), payment_id: None, commitment: None, error: None });
            }
        }
        wallet.save(&path).unwrap();

        let s = service(Wallet::open(&path, b"correct horse battery").unwrap(), &path, proofs.clone());
        // Before the restart is handled the old states are still what the file says.
        assert_eq!(status(&s, 1)["result"]["status"], "failed", "a finished job from before the restart");
        assert!(status(&s, 1)["result"]["error"].as_str().unwrap().contains("cannot reach"));
        assert_eq!(s.resume_jobs(3600).unwrap(), [7]);
        {
            let g = s.state.lock().unwrap();
            let scan = g.wallet.scan();
            assert_eq!(scan.pending.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(), [paid.as_str()], "the lock of the stopped proof is gone, the payment's stays");
            assert_eq!(scan.jobs[&7].resumed, 1);
        }
        // Job 7 ran again (here it fails on the node that is down); nothing was proven twice.
        let seven = wait_done(&s, 7);
        assert!(seven["status"] == "failed" && seven["error"].as_str().unwrap().contains("cannot reach"), "{seven}");
        // Job 8: sent or not is for the chain to say. Its inputs stay locked.
        let eight = status(&s, 8);
        assert_eq!((eight["result"]["status"].as_str(), eight["result"]["payment_id"].as_str()), (Some("unconfirmed"), Some(paid.as_str())), "{eight}");
        assert!(eight["result"]["error"].as_str().unwrap().contains("stopped while it sent"));
        // Jobs 9 and 10 are not run again.
        for id in [9, 10] {
            let v = status(&s, id);
            assert!(v["result"]["status"] == "failed" && v["result"]["error"].as_str().unwrap().contains("no payment was sent"), "{v}");
        }
        // A repeat under any of the ids answers for its job and starts nothing.
        for (id, job, state) in [("payout-1", 1, "failed"), ("payout-7", 7, "failed"), ("payout-8", 8, "unconfirmed"), ("payout-9", 9, "failed")] {
            let again = transfer(&s, id, if job == 1 { 500 } else { 900 });
            assert_eq!((again["result"]["job"].as_u64(), again["result"]["status"].as_str(), again["result"]["repeated"].as_bool()), (Some(job), Some(state), Some(true)), "{again}");
        }
        assert_eq!(jobs(&s), 5);
        assert_eq!(proofs.load(Ordering::SeqCst), 0);
        // A second start changes nothing more.
        drop(s);
        let s = service(Wallet::open(&path, b"correct horse battery").unwrap(), &path, proofs.clone());
        assert!(s.resume_jobs(3600).unwrap().is_empty());
        assert_eq!(status(&s, 8)["result"]["status"], "unconfirmed");
        assert_eq!(transfer(&s, "payout-11", 500)["result"]["job"].as_u64(), Some(11), "job numbers go on after the stored ones");
        wait_done(&s, 11);
        std::fs::remove_dir_all(&d).ok();
    }

    /// A payment sent without the node's answer is decided by the chain: mined, or not mined
    /// within its window with its inputs unspent.
    #[test]
    fn an_unconfirmed_job_is_decided_by_the_chain() {
        let mut scan = crate::scan::ScanState::default();
        for (job_id, pid) in [(1, "p1"), (2, "p2"), (3, "p3"), (4, "p4")] {
            scan.jobs.insert(job_id, JobRecord { payment_id: Some(pid.into()), error: Some("timeout".into()), ..job("unconfirmed", 1, "r") });
            scan.sent.push(SentPayment { inputs: vec![format!("n{job_id}")], ..sent(pid) });
        }
        // 1: still waiting. 2: seen in a block. 3: settled with its input spent. 4: its window
        // passed and the input is unspent.
        scan.pending = vec![pending("p1", &["n1"]), mined(pending("p2", &["n2"]), 40)];
        scan.notes = vec![note("n1", None), note("n2", Some(40)), note("n3", Some(41)), note("n4", None)];
        settle_jobs(&mut scan);
        let state = |id: u64| (scan.jobs[&id].status.as_str(), scan.jobs[&id].error.as_deref());
        assert_eq!(state(1), ("unconfirmed", Some("timeout")));
        assert_eq!(state(2), ("submitted", None));
        assert_eq!(state(3), ("submitted", None));
        assert_eq!(state(4).0, "failed");
        assert!(state(4).1.unwrap().contains("not mined within its window"));
        // While a rescan has not found the input again, nothing is decided.
        let mut scan = crate::scan::ScanState::default();
        scan.jobs.insert(1, JobRecord { payment_id: Some("p1".into()), ..job("unconfirmed", 1, "r") });
        scan.sent.push(SentPayment { inputs: vec!["n1".into()], ..sent("p1") });
        settle_jobs(&mut scan);
        assert_eq!(scan.jobs[&1].status, "unconfirmed");
    }

    fn mined(mut p: crate::scan::PendingSpend, height: u64) -> crate::scan::PendingSpend {
        p.mined_height = Some(height);
        p
    }

    /// An address of another note version is refused when the transfer is asked for, with no
    /// job and no proof, and `validate_address` says so beforehand.
    #[test]
    fn an_address_of_another_note_version_is_refused_at_once() {
        let d = std::env::temp_dir().join(format!("z0wallet-rpc-versions-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let kdf = crate::KdfParams::insecure_for_tests;
        let old = Wallet::create("z0-dev", b"correct horse battery", kdf()).unwrap();
        let (new, _) = Wallet::create_with_phrase_as("z0-dev", b"correct horse battery", kdf(), crate::CapabilityForm::V3(None)).unwrap();
        let (other, _) = Wallet::create_with_phrase_as("z0-dev", b"correct horse battery", kdf(), crate::CapabilityForm::V3(None)).unwrap();
        assert!(new.is_tagged() && !old.is_tagged());
        let proofs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for (wallet, theirs, bad, good) in [(new.clone(), 2, old.address(), other.address()), (old.clone(), 3, new.address(), old.address())] {
            let path = d.join(format!("w{theirs}.json"));
            wallet.save(&path).unwrap();
            let s = service(wallet, &path, proofs.clone());
            let v = s.handle(&json!({"method": "validate_address", "params": {"address": bad}}));
            assert_eq!((v["result"]["valid"].as_bool(), v["result"]["payable"].as_bool(), v["result"]["note_version"].as_u64()), (Some(true), Some(false), Some(theirs)), "{v}");
            assert!(v["result"]["error"].as_str().unwrap().contains("cannot be converted"), "{v}");
            let t = s.handle(&json!({"method": "transfer", "params": {"address": bad, "amount": 500, "request_id": "p-1"}}));
            assert!(t["error"].as_str().unwrap().contains(&format!("is for note version {theirs}")), "{t}");
            assert_eq!(jobs(&s), 0, "no job was started");
            assert!(s.state.lock().unwrap().wallet.scan().transfer_requests.is_empty(), "the request id is free for the corrected address");
            let v = s.handle(&json!({"method": "validate_address", "params": {"address": good}}));
            assert_eq!((v["result"]["payable"].as_bool(), v["result"].get("error").is_none()), (Some(true), true), "{v}");
            let t = s.handle(&json!({"method": "transfer", "params": {"address": good, "amount": 500, "request_id": "p-1"}}));
            assert_eq!(t["result"]["status"], "preparing", "{t}");
            wait_done(&s, t["result"]["job"].as_u64().unwrap());
        }
        assert_eq!(proofs.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(&d).ok();
    }

    /// A node of note version 3.
    struct V3Info(&'static str);
    impl NodeRpc for V3Info {
        fn call(&mut self, method: &str, _: Value) -> Result<Value, WalletError> {
            match method {
                "getinfo" => Ok(json!({"network": self.0, "chain_id": hex::encode(crate::chain_id_for_network(self.0)), "protocol_version": 1, "height": 0, "note_version": 3})),
                _ => Err(WalletError::Node("down".into())),
            }
        }
    }

    /// `payable` is decided by the network's note version, not by the serving wallet's: a
    /// version 2 address is refused on a version 3 network, asked from the node or, with no node,
    /// fixed by the rules of main and test.
    #[test]
    fn validate_address_refuses_version_2_on_a_version_3_network() {
        let d = std::env::temp_dir().join(format!("z0wallet-rpc-netversion-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let kdf = crate::KdfParams::insecure_for_tests;
        let pass = b"correct horse battery";
        let check = |s: &WalletService, address: &str| {
            let v = s.handle(&json!({"method": "validate_address", "params": {"address": address}}));
            (v["result"]["valid"].as_bool(), v["result"]["payable"].as_bool(), v["result"]["note_version"].as_u64(), v["result"]["error"].as_str().map(str::to_string))
        };

        let old = Wallet::create("z0-dev", pass, kdf()).unwrap();
        let path = d.join("dev.json");
        old.save(&path).unwrap();
        let keys = old.unlock(pass).unwrap();
        let s = WalletService::new(old.clone(), path, Some(keys), Arc::new(|| Box::new(V3Info("z0-dev")) as Box<dyn NodeRpc>), None);
        let (valid, payable, version, error) = check(&s, &old.address());
        assert_eq!((valid, payable, version), (Some(true), Some(false), Some(2)));
        assert!(error.unwrap().contains("this network makes version 3 notes"));

        let v2_cap = WalletKeys::generate().unwrap().recipient_capability(crate::chain_id_for_network("z0-test")).unwrap().to_bytes();
        let v3 = Wallet::create_with_phrase_as("z0-test", pass, kdf(), crate::CapabilityForm::main_for_tests()).unwrap().0;
        let path = d.join("test.json");
        v3.save(&path).unwrap();
        for node in [Arc::new(|| Box::new(Down) as Box<dyn NodeRpc>) as NodeFactory, Arc::new(|| Box::new(V3Info("z0-test")) as Box<dyn NodeRpc>)] {
            let s = WalletService::new(v3.clone(), path.clone(), Some(v3.unlock(pass).unwrap()), node, None);
            let (valid, payable, version, _) = check(&s, &crate::address::encode(&v2_cap, crate::chain_id_for_network("z0-test")).unwrap());
            assert_eq!((valid, payable, version), (Some(true), Some(false), Some(2)));
            assert_eq!(check(&s, &v3.address()).1, Some(true));
        }
        std::fs::remove_dir_all(&d).ok();
    }

    /// A version 3 dev node with a registry; `resolveaddress` answers what the test sets.
    struct Registry(Arc<Mutex<Value>>);
    impl NodeRpc for Registry {
        fn call(&mut self, method: &str, _: Value) -> Result<Value, WalletError> {
            match method {
                "getinfo" => Ok(json!({"network": "z0-dev", "chain_id": hex::encode(crate::chain_id_for_network("z0-dev")), "protocol_version": 1, "height": 5, "note_version": 3, "registry": {"activation_height": 0, "burn": 1000}})),
                "resolveaddress" => {
                    let reply = self.0.lock().unwrap();
                    if reply.is_null() {
                        return Err(WalletError::Node("registry unavailable".into()));
                    }
                    Ok(reply.clone())
                }
                _ => Err(WalletError::Node("down".into())),
            }
        }
    }

    #[test]
    fn addresses_come_in_both_forms_with_their_state() {
        let d = std::env::temp_dir().join(format!("z0wallet-rpc-forms-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let pass = b"correct horse battery";
        let (w, _) = Wallet::create_with_phrase_as("z0-dev", pass, crate::KdfParams::insecure_for_tests(), crate::CapabilityForm::V3(None)).unwrap();
        let path = d.join("w.json");
        w.save(&path).unwrap();
        let answer = Arc::new(Mutex::new(json!({"found": false})));
        let a = answer.clone();
        let s = WalletService::new(w.clone(), path, Some(w.unlock(pass).unwrap()), Arc::new(move || Box::new(Registry(a.clone())) as Box<dyn NodeRpc>), None);
        let call = |m: &str, p: Value| s.handle(&json!({"method": m, "params": p}));
        let (long, short) = (w.address(), w.short_address(0).unwrap());

        // Not registered: both forms, the short one not usable.
        let v = call("get_address", json!({}))["result"].clone();
        assert_eq!(
            v,
            json!({"index": 0, "address": long, "long_address": long, "short_address": short, "short_state": "not_registered", "short_registered": false, "short_usable": false})
        );
        let v = call("new_address", json!({"label": "c1"}))["result"].clone();
        assert_eq!((&v["index"], &v["usable"], &v["long_address"], &v["label"]), (&json!(1), &json!(false), &json!(long), &json!("c1")), "{v}");
        let tagged = crate::address::short::ShortAddress::decode(v["address"].as_str().unwrap(), &w.chain_id()).unwrap();
        assert!(tagged.tag.is_some() && v["address"] == v["short_address"] && v["warning"].is_string(), "{v}");
        let refused = call("getnewaddress", json!({"require_registered": true}));
        assert!(refused["error"].as_str().unwrap().contains("not usable yet"), "{refused}");
        let v = call("validate_address", json!({"address": short}))["result"].clone();
        assert_eq!((&v["form"], &v["registered"], &v["payable"], &v["subaddress"]), (&json!("short"), &json!(false), &json!(false), &json!(0)), "{v}");
        assert!(v["error"].as_str().unwrap().contains("ask for the long address"), "{v}");
        let v = call("validate_address", json!({"address": long}))["result"].clone();
        assert_eq!((&v["form"], &v["registered"], &v["payable"]), (&json!("long"), &json!(false), &json!(true)), "{v}");

        // Registered, not final yet: still not usable.
        *answer.lock().unwrap() = json!({"found": true, "final": false, "capability": w.capability_hex()});
        let v = call("get_address", json!({}))["result"].clone();
        assert_eq!((&v["short_state"], &v["short_registered"], &v["short_usable"]), (&json!("confirming"), &json!(true), &json!(false)));

        // Final: usable, and deposit addresses are handed out without a warning.
        *answer.lock().unwrap() = json!({"found": true, "final": true, "capability": w.capability_hex()});
        let v = call("get_address", json!({}))["result"].clone();
        assert_eq!((&v["short_state"], &v["short_usable"]), (&json!("usable"), &json!(true)));
        let v = call("getnewaddress", json!({"label": "c2", "require_registered": true}))["result"].clone();
        assert_eq!((&v["index"], &v["usable"], &v["warning"]), (&json!(2), &json!(true), &Value::Null), "{v}");
        let v = call("validate_address", json!({"address": v["address"].as_str().unwrap()}))["result"].clone();
        assert_eq!((&v["form"], &v["registered"], &v["payable"], &v["subaddress"]), (&json!("short"), &json!(true), &json!(true), &json!(2)), "{v}");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn short_address_payability_tracks_the_registry() {
        let dir = std::env::temp_dir().join(format!("z0wallet-rpc-payable-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pass = b"correct horse battery";
        let (w, _) = Wallet::create_with_phrase_as("z0-dev", pass, crate::KdfParams::insecure_for_tests(), crate::CapabilityForm::V3(None)).unwrap();
        let cap = w.capability_hex();
        let path = dir.join("w.json");
        w.save(&path).unwrap();
        let reply = Arc::new(Mutex::new(Value::Null));
        let node = reply.clone();
        let s = WalletService::new(w.clone(), path, Some(w.unlock(pass).unwrap()), Arc::new(move || Box::new(Registry(node.clone()))), None);
        let validate = |address: &str| s.handle(&json!({"method": "validate_address", "params": {"address": address}}))["result"].clone();
        let tagged = s.handle(&json!({"method": "new_address", "params": {"label": "payout"}}));
        let addresses = [w.short_address(0).unwrap(), tagged["result"]["short_address"].as_str().unwrap().to_owned()];

        for (answer, registered, reason) in [
            (json!({"found": false}), json!(false), Some("not registered")),
            (json!({"found": true, "capability": cap, "settled": false, "final": false}), json!(true), Some("not settled")),
            (json!({"found": true, "capability": cap, "settled": true, "final": false}), json!(true), None),
            (json!({"found": true, "capability": cap, "final": true}), json!(true), None),
            (json!({"found": true, "final": true, "capability": "00"}), json!(true), Some("does not hash")),
            (json!({}), Value::Null, Some("retry")),
            (Value::Null, Value::Null, Some("retry")),
        ] {
            *reply.lock().unwrap() = answer;
            for address in &addresses {
                let v = validate(address);
                assert_eq!(v["valid"], true, "{v}");
                assert_eq!(v.get("registered"), Some(&registered), "{v}");
                assert_eq!(v["payable"], reason.is_none(), "{v}");
                match reason {
                    Some(reason) => assert!(v["error"].as_str().unwrap().contains(reason), "{v}"),
                    None => assert!(v.get("error").is_none(), "{v}"),
                }
            }
            let long = validate(&w.address());
            assert_eq!(long.get("registered"), Some(&registered), "{long}");
            assert_eq!(long["payable"], true, "{long}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Each proof has a prover to itself, and a job that waits for one stops waiting when the
    /// server shuts down.
    #[test]
    fn a_prover_serves_one_proof_at_a_time() {
        let prove: ProveFn = Arc::new(|_, _| Ok(vec![]));
        let seats = Seats::new(vec![Seat { prove: prove.clone(), local: true }, Seat { prove, local: false }]);
        let no = AtomicBool::new(false);
        let first = seats.take(&no).unwrap();
        let second = seats.take(&no).unwrap();
        assert_eq!((first.index, second.index), (0, 1));
        let stop = AtomicBool::new(false);
        std::thread::scope(|s| {
            let waiting = s.spawn(|| seats.take(&stop).map(|t| t.index));
            std::thread::sleep(Duration::from_millis(50));
            assert!(!waiting.is_finished(), "both provers are busy");
            drop(second);
            assert_eq!(waiting.join().unwrap().unwrap(), 1, "the prover that became free");
            let _second = seats.take(&no).unwrap();
            let waiting = s.spawn(|| seats.take(&stop).map(|t| t.index));
            stop.store(true, Ordering::SeqCst);
            assert!(waiting.join().unwrap().unwrap_err().to_string().contains("cancelled"));
        });
        drop(first);
        assert_eq!(seats.take(&no).unwrap().index, 0, "the first free prover in the configured order");
    }

    /// What a job reserves is locked for every other job and free for its own plans. The
    /// reservation outlives a restart only with its job.
    #[test]
    fn a_job_reserves_the_notes_it_plans_with() {
        let d = std::env::temp_dir().join(format!("z0wallet-rpc-hold-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join("w.json");
        let mut wallet = Wallet::create("z0-dev", b"correct horse battery", crate::KdfParams::insecure_for_tests()).unwrap();
        let (a, b, c) = (note("aa", None), note("bb", None), note("cc", None));
        wallet.scan_mut().notes = vec![a.clone(), b.clone(), c.clone()];
        hold(&mut wallet, 1, ["aa".to_string(), "bb".to_string()]);
        hold(&mut wallet, 2, ["cc".to_string()]);
        hold(&mut wallet, 1, ["bb".to_string()]);
        let locked = |scan: &ScanState| [&a, &b, &c].map(|n| scan.is_pending(n));
        assert_eq!(locked(wallet.scan()), [true, true, true]);
        assert_eq!(locked(&job_scan(&wallet, 1)), [false, false, true], "job 1 plans with its own notes");
        assert_eq!(wallet.scan().pending.len(), 2, "one reservation per job");
        // A proof of the job takes over the lock of its inputs.
        unhold(&mut wallet, 1, &["aa".to_string()]);
        assert_eq!(locked(wallet.scan()), [false, true, true]);
        unhold(&mut wallet, 1, &["bb".to_string()]);
        assert!(!wallet.scan().pending.iter().any(|p| p.id == hold_id(1)), "an empty reservation is gone");
        hold(&mut wallet, 1, ["aa".to_string()]);
        // Reservations are not locks of stopped proofs and do not expire.
        wallet.scan_mut().pending.push(pending("job-1-merge-0", &["bb"]));
        assert!(release_stopped_proofs(&mut wallet));
        assert_eq!(locked(wallet.scan()), [true, false, true]);
        wallet.scan_mut().settle_pending(u64::MAX - 1);
        assert_eq!(locked(wallet.scan()), [true, false, true]);
        // After a restart job 1 runs again and keeps its notes; job 2 is too old and loses them.
        let now = now_unix();
        wallet.scan_mut().jobs.insert(1, job("consolidating", now, "p-1"));
        wallet.scan_mut().jobs.insert(2, job("consolidating", now - 10_000, "p-2"));
        wallet.save(&path).unwrap();
        let s = service(wallet, &path, Arc::new(std::sync::atomic::AtomicUsize::new(0)));
        assert_eq!(s.resume_jobs(7200).unwrap(), [1]);
        {
            let g = s.state.lock().unwrap();
            assert!(!g.wallet.scan().pending.iter().any(|p| p.id == hold_id(2)));
            assert_eq!(g.wallet.scan().jobs[&2].status, "failed");
        }
        // Job 1 ends here (no node): its reservation ends with it.
        assert_eq!(wait_done(&s, 1)["status"], "failed");
        assert!(s.state.lock().unwrap().wallet.scan().pending.is_empty());
        std::fs::remove_dir_all(&d).ok();
    }

    /// A job waits for its own merges only: while one is with the node, and after that for as
    /// many blocks as the configured time makes.
    #[test]
    fn a_job_waits_for_its_own_merges() {
        let mut wallet = Wallet::create("z0-dev", b"correct horse battery", crate::KdfParams::insecure_for_tests()).unwrap();
        let mut merged = note("aa", None);
        merged.height = 100;
        wallet.scan_mut().notes = vec![merged];
        let mut j = job("consolidating", now_unix(), "p-1");
        j.merge_ids = vec!["m1".into()];
        wallet.scan_mut().jobs.insert(1, j);
        wallet.scan_mut().jobs.insert(2, job("consolidating", now_unix(), "p-2"));
        wallet.scan_mut().pending.push(pending("m1", &["bb"]));
        hold(&mut wallet, 1, ["aa".to_string()]);
        assert!(merges_pending(wallet.scan(), 1, 0));
        assert!(!merges_pending(wallet.scan(), 2, 0), "another job's merge");
        // The merge is final: the wallet has dropped its pending send.
        wallet.scan_mut().pending.retain(|p| p.id != "m1");
        assert!(!merges_pending(wallet.scan(), 1, 0));
        let at = |wallet: &mut Wallet, height: u64| wallet.scan_mut().recent = vec![crate::scan::BlockRef { height, id: String::new() }];
        at(&mut wallet, 100);
        assert!(!merges_pending(wallet.scan(), 1, 1), "one block deep in its own block");
        assert!(merges_pending(wallet.scan(), 1, 4));
        at(&mut wallet, 102);
        assert!(merges_pending(wallet.scan(), 1, 4));
        at(&mut wallet, 103);
        assert!(!merges_pending(wallet.scan(), 1, 4));
    }

    /// Jobs are listed by state and kind; an idempotency key is a request id; a payment the
    /// node took that never got mined fails once its window passed, one that was mined is
    /// confirmed at the credit depth.
    #[test]
    fn the_journal_lists_jobs_by_state() {
        let d = std::env::temp_dir().join(format!("z0wallet-rpc-journal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join("w.json");
        let mut wallet = Wallet::create("z0-dev", b"correct horse battery", crate::KdfParams::insecure_for_tests()).unwrap();
        let address = wallet.address();
        let now = now_unix();
        {
            let scan = wallet.scan_mut();
            scan.recent = vec![crate::scan::BlockRef { height: 100, id: String::new() }];
            // 3: mined at 81 (20 deep). 4: mined at 95. 5: its window passed, input unspent.
            for (id, pid, input, spent) in [(3, "p3", "n3", Some(81)), (4, "p4", "n4", Some(95)), (5, "p5", "n5", None)] {
                scan.jobs.insert(id, JobRecord { payment_id: Some(pid.into()), ..job("submitted", now, &format!("r-{id}")) });
                scan.sent.push(SentPayment { inputs: vec![input.into()], ..sent(pid) });
                scan.notes.push(note(input, spent));
            }
            scan.jobs.insert(6, JobRecord { kind: "consolidate".into(), request_id: None, ..job("consolidating", now, "") });
            settle_jobs(scan);
        }
        wallet.save(&path).unwrap();
        let proofs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let s = service(wallet, &path, proofs).with_credit_depth(20);
        let list = |p: Value| -> Vec<(u64, String)> {
            let v = s.handle(&json!({"method": "list_jobs", "params": p}));
            v["result"]["jobs"].as_array().unwrap_or_else(|| panic!("{v}")).iter().map(|j| (j["job"].as_u64().unwrap(), j["state"].as_str().unwrap().to_string())).collect()
        };
        let pairs = |l: &[(u64, &str)]| l.iter().map(|(a, b)| (*a, b.to_string())).collect::<Vec<_>>();
        assert_eq!(list(json!({})), pairs(&[(3, "confirmed"), (4, "sent"), (5, "failed"), (6, "queued")]));
        assert_eq!(list(json!({"state": "sent"})), pairs(&[(4, "sent")]));
        assert_eq!(list(json!({"kind": "consolidate"})), pairs(&[(6, "queued")]));
        assert_eq!(list(json!({"limit": 1})), pairs(&[(3, "confirmed")]));
        assert!(list(json!({"since": now + 10})).is_empty());
        assert!(s.handle(&json!({"method": "list_jobs", "params": {"state": "done"}}))["error"].as_str().unwrap().contains("state must be one of"));
        let v = s.handle(&json!({"method": "get_transfer_status", "params": {"job": 3}}))["result"].clone();
        assert_eq!((v["state"].as_str(), v["confirmations"].as_u64(), v["request_id"].as_str(), v["kind"].as_str()), (Some("confirmed"), Some(20), Some("r-3"), Some("transfer")), "{v}");
        let v = s.handle(&json!({"method": "get_transfer_status", "params": {"job": 5}}))["result"].clone();
        assert!(v["error"].as_str().unwrap().contains("not mined within its window"), "{v}");

        // An idempotency key starts one job however often it is sent.
        let pay = |key: &str| s.handle(&json!({"method": "transfer", "params": {"address": address, "amount": 500, "idempotency_key": key}}));
        let first = pay("w-1");
        let again = pay("w-1");
        assert_eq!(first["result"]["job"], again["result"]["job"]);
        assert_eq!(again["result"]["repeated"], true);
        wait_done(&s, first["result"]["job"].as_u64().unwrap());
        assert_eq!(list(json!({"kind": "transfer", "state": "failed"})).len(), 2);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn token_compare() {
        assert!(super::token_matches("Bearer abc", "Bearer abc"));
        assert!(!super::token_matches("Bearer abd", "Bearer abc"));
        assert!(!super::token_matches("Bearer ab", "Bearer abc"));
        assert!(!super::token_matches("", "Bearer abc"));
    }

    /// A chain of empty blocks up to `tip`. `during` runs once, at the first block request.
    #[derive(Clone)]
    struct Chain {
        tip: Arc<std::sync::atomic::AtomicU64>,
        during: Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>>,
    }

    impl Chain {
        fn at(tip: u64) -> Self {
            Self { tip: Arc::new(tip.into()), during: Arc::default() }
        }
    }

    impl NodeRpc for Chain {
        fn call(&mut self, method: &str, p: Value) -> Result<Value, WalletError> {
            let tip = self.tip.load(Ordering::SeqCst);
            let id = |h: u64| format!("{h:0128x}");
            match method {
                "getinfo" => Ok(json!({"network": "z0-dev", "chain_id": hex::encode(crate::chain_id_for_network("z0-dev")), "protocol_version": 1, "height": tip, "finalized_height": tip})),
                "getblocks" => {
                    let first = self.during.lock().unwrap().take();
                    if let Some(f) = first {
                        f();
                    }
                    let (from, count) = (p["from"].as_u64().unwrap(), p["count"].as_u64().unwrap());
                    let blocks: Vec<Value> = (from..=tip)
                        .take(count as usize)
                        .map(|h| json!({"height": h, "id": id(h + 1), "parent": id(h), "reward_outputs": [], "reward_openings": [], "payment_statements": []}))
                        .collect();
                    Ok(json!({"tip_height": tip, "blocks": blocks}))
                }
                _ => Err(WalletError::Node("unknown method".into())),
            }
        }
    }

    fn on_chain(tag: &str, chain: &Chain, fill: impl FnOnce(&mut ScanState)) -> (WalletService, PathBuf) {
        let d = std::env::temp_dir().join(format!("z0wallet-rpc-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join("w.json");
        let mut wallet = Wallet::create("z0-dev", b"correct horse battery", crate::KdfParams::insecure_for_tests()).unwrap();
        fill(wallet.scan_mut());
        let keys = wallet.unlock(b"correct horse battery").unwrap();
        let c = chain.clone();
        (WalletService::new(wallet, path.clone(), Some(keys), Arc::new(move || Box::new(c.clone()) as Box<dyn NodeRpc>), None), path)
    }

    /// The file may trail the chain for a while, but it holds every step of a job at once.
    #[test]
    fn a_sync_waits_to_be_written_and_a_job_does_not() {
        let chain = Chain::at(5);
        let (s, path) = on_chain("save", &chain, |_| ());
        let height = || Wallet::open(&path, b"correct horse battery").unwrap().scan().next_height();
        s.syncer.run(&s.state).unwrap();
        assert_eq!(height(), 6, "the first sync is written");
        let file = std::fs::read(&path).unwrap();
        chain.tip.store(9, Ordering::SeqCst);
        s.syncer.run(&s.state).unwrap();
        assert_eq!(s.state.lock().unwrap().wallet.scan().next_height(), 10);
        assert!(std::fs::read(&path).unwrap() == file, "written a moment ago");

        let id = s.add_job(&mut s.state.lock().unwrap(), job("preparing", 1, "p-1"), Some("d".into())).unwrap();
        let on_disk = Wallet::open(&path, b"correct horse battery").unwrap();
        assert_eq!(on_disk.scan().jobs[&id].status, "preparing");
        assert_eq!(on_disk.scan().transfer_requests["p-1"].job, id);
        assert_eq!(on_disk.scan().next_height(), 10, "and what the sync found goes with it");
        set_job(&s.state, id, |j| "proving".clone_into(&mut j.status));
        assert_eq!(Wallet::open(&path, b"correct horse battery").unwrap().scan().jobs[&id].status, "proving");

        // Nothing new: nothing to write, even when the last write is long ago.
        let file = std::fs::read(&path).unwrap();
        s.state.lock().unwrap().saved.as_mut().unwrap().1 -= SYNC_SAVE_EVERY;
        s.syncer.run(&s.state).unwrap();
        s.state.lock().unwrap().save().unwrap();
        assert!(std::fs::read(&path).unwrap() == file);
        chain.tip.store(11, Ordering::SeqCst);
        s.syncer.run(&s.state).unwrap();
        assert_eq!(height(), 12, "due again");

        // A write that failed is made up for at the next sync.
        let dir = path.parent().unwrap().to_path_buf();
        let away = dir.with_extension("away");
        std::fs::rename(&dir, &away).unwrap();
        set_job(&s.state, id, |j| "consolidating".clone_into(&mut j.status));
        std::fs::rename(&away, &dir).unwrap();
        s.syncer.run(&s.state).unwrap();
        assert_eq!(Wallet::open(&path, b"correct horse battery").unwrap().scan().jobs[&id].status, "consolidating");
    }

    /// A job recorded while a sync runs on its copy is not lost with the old wallet.
    #[test]
    fn a_change_during_a_sync_is_kept() {
        let chain = Chain::at(5);
        let (s, path) = on_chain("during", &chain, |_| ());
        let s = Arc::new(s);
        let other = s.clone();
        *chain.during.lock().unwrap() = Some(Box::new(move || {
            other.add_job(&mut other.state.lock().unwrap(), job("preparing", 1, "p-1"), Some("d".into())).unwrap();
        }));
        s.syncer.run(&s.state).unwrap();
        for wallet in [&*s.state.lock().unwrap().wallet, &Wallet::open(&path, b"correct horse battery").unwrap()] {
            assert_eq!(wallet.scan().jobs.len(), 1);
            assert_eq!(wallet.scan().transfer_requests.len(), 1);
        }
        assert_eq!(s.state.lock().unwrap().wallet.scan().next_height(), 6);
    }

    /// The one-pass lookups give what asking note by note gives, and the outputs of payments
    /// on their way count once, whether or not the payment is mined.
    #[test]
    fn a_wallet_full_of_pending_payments_counts_its_notes_right() {
        let mut scan = ScanState { recent: vec![crate::scan::BlockRef { height: 2000, id: String::new() }], anchor: 1990, ..ScanState::default() };
        scan.notes = (0..12).map(|k| Note { amount: 10 + k, ..note(&format!("n{k}"), (k % 4 == 3).then_some(9)) }).collect();
        scan.notes[4].height = 1995;
        scan.notes[5].role = crate::scan::NoteRole::Miner;
        scan.notes[6].role = crate::scan::NoteRole::Miner;
        scan.notes[6].height = 1980;
        let send = |id: &str, input: &str, change: &str| (crate::scan::PendingSpend { change: 3, ..pending(id, &[input]) }, SentPayment { change_outputs: vec![change.into()], ..sent(id) });
        for (id, input, change, at) in [("a", "n0", "c0", None), ("b", "n3", "c1", Some(1996)), ("c", "n7", "n8", Some(50)), ("d", "n9", "c3", None)] {
            let (p, s) = send(id, input, change);
            scan.pending.push(crate::scan::PendingSpend { mined_height: at, ..p });
            scan.sent.push(s);
        }
        let one_by_one: Vec<&str> = scan.notes.iter().filter(|n| scan.is_spendable(n)).map(|n| n.commitment.as_str()).collect();
        assert_eq!(scan.spendable_notes().map(|n| n.commitment.as_str()).collect::<Vec<_>>(), one_by_one);
        assert!(one_by_one.contains(&"n1") && !one_by_one.iter().any(|c| ["n0", "n3", "n4", "n9"].contains(c)), "{one_by_one:?}");
        assert!(scan.notes.iter().all(|n| scan.locked().contains(n.commitment.as_str()) == scan.is_pending(n)));
        let b = scan.balance();
        assert_eq!(b.spendable, scan.notes.iter().filter(|n| scan.is_spendable(n)).map(|n| n.amount).sum::<u64>());
        assert_eq!(b.pending_out, 10 + 19);
        // The change of a, b and d is on its way; that of c is a note already.
        assert_eq!(scan.unfound_outputs(""), [(3, 2011), (3, 2006), (3, 2011)]);
    }
}
