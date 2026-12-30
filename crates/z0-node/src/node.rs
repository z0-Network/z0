//! The node: chain + store, templates and submission.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ops::{Deref, DerefMut};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha3::{Digest, Sha3_512};

use z0_ledger::issuance::{EmissionIssuance, SplitIssuance};
use z0_ledger::{
    block_id_full, block_id_of_digest, decode_block_body, encode_block_body, encode_body, BlockBody, BlockId, BodyDigest, ChainParams,
    BodySource, LedgerError, PaymentProofVerifier, PaymentTx, RewardPolicy, StakeTx,
};
use z0_mining::header::{body_root_from_digests, ChildHeader, TxDigests};
use z0_mining::parents::ProofFamily;
use z0_mining::relay::RelayBatch;
use z0_mining::{BlockSeal, Chain, ChainError, Submitted};
use z0_relation::{Digest64, TransportContext};

use crate::mempool::{Checked, Mempool, MempoolLimits, PaymentId, PaymentRefusal};
use crate::params::NetworkParams;
use crate::stake_gate::Deferring;
use crate::staking::{StakePool, StakePoolLimits, StakeRefusal};
use crate::stall::{FeedState, Refused};
use crate::store::{ArchivedRefs, BlockIndex, BlockReader, BlockRef, BlockStore, Opened, PendingSync, Record, StoreBodies, StoreError, StoredBlock};
use crate::checkpoint::{self, NodeParts, CHECKPOINT_EVERY};
use crate::witness::LeafIndex;

/// Suite 1 payments are refused unless a test hook installs a verifier.
struct NoPaymentsYet;
impl PaymentProofVerifier for NoPaymentsYet {
    fn verify(&self, _: &[u8], _: &[u8], _: &TransportContext) -> Result<(), String> {
        Err("this dev node has no payment proof verifier configured".into())
    }
}

/// Whether `text` starts like a z0 address: a known prefix (`z0`, `z0t`, `z0dev`, `z0dev`)
/// followed by the Bech32 separator `1`, in either case.
pub fn is_address_text(text: &str) -> bool {
    let t = text.trim_start().to_ascii_lowercase();
    z0_address::KNOWN_HRPS.iter().any(|hrp| t.starts_with(&format!("{hrp}1")))
}

use crate::votes::{apply_finality, prune_reorg_data, VotePool, REORG_HORIZON};

thread_local! {
    static REPLAYING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(feature = "test-hooks")]
thread_local! {
    static AUX_LOCK_OVERRIDE: std::cell::Cell<Option<crate::params::AuxLockPins>> = const { std::cell::Cell::new(None) };
}

/// True while this thread replays the block store at open. Every stored block passed full
/// validation, proofs included, before it was written, so replay rebuilds the state without
/// verifying its proofs again; every other rule is checked as before.
pub(crate) fn replaying() -> bool {
    REPLAYING.with(std::cell::Cell::get)
}

/// One verifier shared by the ledger (block connection) and the mempool (admission).
struct SharedVerifier(Arc<dyn PaymentProofVerifier>);
impl PaymentProofVerifier for SharedVerifier {
    fn verify(&self, statement: &[u8], proof: &[u8], context: &TransportContext) -> Result<(), String> {
        if replaying() {
            return Ok(());
        }
        self.0.verify(statement, proof, context)
    }

    fn verify_hashed(&self, statement: &[u8], proof: &[u8], digests: (&Digest64, &Digest64), context: &TransportContext) -> Result<(), String> {
        if replaying() {
            return Ok(());
        }
        self.0.verify_hashed(statement, proof, digests, context)
    }
}

/// Resident and peak resident bytes of this process (Linux; zeros elsewhere).
pub fn process_memory() -> (u64, u64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let kb = |key: &str| {
        status.lines().find_map(|l| l.strip_prefix(key)).and_then(|v| v.trim().trim_end_matches("kB").trim().parse::<u64>().ok()).unwrap_or(0) * 1024
    };
    (kb("VmRSS:"), kb("VmHWM:"))
}

/// Proof verifications running at once in the process, whoever asked (blocks, peers' payments,
/// RPC): each holds a proof and the verifier's working memory.
pub fn verify_slots() -> usize {
    std::thread::available_parallelism().map_or(2, |n| n.get()).clamp(1, PROOF_THREADS)
}

static SLOTS: (Mutex<usize>, std::sync::Condvar) = (Mutex::new(0), std::sync::Condvar::new());

/// Run one proof verification `f` in a free slot ([`verify_slots`]).
pub(crate) fn in_verify_slot<T>(f: impl FnOnce() -> T) -> T {
    struct Slot;
    impl Drop for Slot {
        fn drop(&mut self) {
            *SLOTS.0.lock().unwrap_or_else(|e| e.into_inner()) -= 1;
            SLOTS.1.notify_one();
        }
    }
    let max = verify_slots();
    let mut busy = SLOTS.0.lock().unwrap_or_else(|e| e.into_inner());
    while *busy >= max {
        busy = SLOTS.1.wait(busy).unwrap_or_else(|e| e.into_inner());
    }
    *busy += 1;
    drop(busy);
    let _slot = Slot;
    f()
}

/// Proofs remembered per generation of [`Remembering`]; two generations at most.
const REMEMBERED_GENERATION: usize = 4096;

/// A payment verifier that remembers what it accepted, so a proof the mempool verified is not
/// verified again when its block is connected. A remembered call is one the real verifier
/// accepted with exactly these statement and proof bytes against exactly this context; a
/// refusal is never remembered. One per verifier: a proof accepted under one suite says
/// nothing about another.
pub struct Remembering {
    inner: Arc<dyn PaymentProofVerifier>,
    accepted: Mutex<(HashSet<Digest64>, HashSet<Digest64>)>,
    /// Proofs being verified right now: a payment relayed by several peers at once is verified
    /// by the first call, the others wait for its outcome.
    running: Mutex<HashMap<Digest64, Flight>>,
}

/// Outcome of one verification, shared with the calls waiting for it.
type Flight = Arc<(Mutex<Option<Result<(), String>>>, Condvar)>;

impl Remembering {
    pub fn new(inner: Arc<dyn PaymentProofVerifier>) -> Self {
        Self { inner, accepted: Mutex::default(), running: Mutex::default() }
    }

    fn key(digests: &TxDigests, context: &TransportContext) -> Digest64 {
        let mut h = Sha3_512::new();
        h.update(b"z0.node.payment-proof.v1");
        h.update(digests.statement);
        h.update(digests.proof);
        h.update(z0_ledger::encode_context(context));
        h.finalize().into()
    }

    /// Take the proof with these digests as accepted against `context` without verifying it
    /// (a block on the checkpointed chain, [`assumed_valid`]).
    fn assume(&self, digests: &TxDigests, context: &TransportContext) {
        let key = Self::key(digests, context);
        let mut seen = self.accepted.lock().unwrap_or_else(|e| e.into_inner());
        if seen.0.len() >= REMEMBERED_GENERATION {
            seen.1 = std::mem::take(&mut seen.0);
        }
        seen.0.insert(key);
    }

    /// Whether the proof with these digests was accepted against `context`.
    pub fn accepted(&self, digests: &TxDigests, context: &TransportContext) -> bool {
        let key = Self::key(digests, context);
        let seen = self.accepted.lock().unwrap_or_else(|e| e.into_inner());
        seen.0.contains(&key) || seen.1.contains(&key)
    }
}

impl PaymentProofVerifier for Remembering {
    fn verify(&self, statement: &[u8], proof: &[u8], context: &TransportContext) -> Result<(), String> {
        let d = TxDigests::of(statement, proof);
        self.verify_hashed(statement, proof, (&d.statement, &d.proof), context)
    }

    /// The digests must be those of `statement` and `proof`; the ledger passes the ones its
    /// block id was computed from.
    fn verify_hashed(&self, statement: &[u8], proof: &[u8], digests: (&Digest64, &Digest64), context: &TransportContext) -> Result<(), String> {
        let key = Self::key(&TxDigests { statement: *digests.0, proof: *digests.1 }, context);
        {
            let seen = self.accepted.lock().unwrap_or_else(|e| e.into_inner());
            if seen.0.contains(&key) || seen.1.contains(&key) {
                return Ok(());
            }
        }
        let flight = {
            let mut running = self.running.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(f) = running.get(&key).cloned() {
                drop(running);
                let (out, done) = &*f;
                let mut out = out.lock().unwrap_or_else(|e| e.into_inner());
                loop {
                    match out.as_ref() {
                        Some(o) => return o.clone(),
                        None => out = done.wait(out).unwrap_or_else(|e| e.into_inner()),
                    }
                }
            }
            // Accepted while we took the lock: the caller that verified it is done.
            if self.accepted(&TxDigests { statement: *digests.0, proof: *digests.1 }, context) {
                return Ok(());
            }
            let f = Flight::default();
            running.insert(key, f.clone());
            f
        };
        // Cleared even if the verifier panics, so waiters are never left behind.
        struct Land<'a>(&'a Remembering, Digest64, Flight, Option<Result<(), String>>);
        impl Drop for Land<'_> {
            fn drop(&mut self) {
                let out = self.3.take().unwrap_or_else(|| Err("payment proof verification aborted".into()));
                if out.is_ok() {
                    let mut seen = self.0.accepted.lock().unwrap_or_else(|e| e.into_inner());
                    if seen.0.len() >= REMEMBERED_GENERATION {
                        seen.1 = std::mem::take(&mut seen.0);
                    }
                    seen.0.insert(self.1);
                }
                self.0.running.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.1);
                *self.2 .0.lock().unwrap_or_else(|e| e.into_inner()) = Some(out);
                self.2 .1.notify_all();
            }
        }
        let mut land = Land(self, key, flight, None);
        let out = in_verify_slot(|| self.inner.verify(statement, proof, context));
        land.3 = Some(out.clone());
        out
    }

    fn public_values(&self, statement: &[u8], context: &TransportContext) -> Result<Vec<u32>, String> {
        self.inner.public_values(statement, context)
    }
}

/// Header commitments of the most recently stored blocks (oldest forgotten first): lets the
/// peer network drop an announcement of a block this node has without rebuilding it.
const RECENT_HEADERS: usize = 4096;

/// Block ids of the main chain from height 1, the first 32 bytes of each. A block whose id is
/// listed at its height is the block this release was made against: its proofs are not checked
/// again during a catch-up. Every other rule still applies, and any other block is checked in
/// full. A block id commits to its whole chain, so a listed id cannot occur on another chain.
static CHECKPOINTS_MAIN: &[u8] = include_bytes!("../checkpoints/main.bin");

#[cfg(feature = "test-hooks")]
static TEST_CHECKPOINTS: std::sync::RwLock<Vec<BlockId>> = std::sync::RwLock::new(Vec::new());

/// Tests: the ids of blocks 1 to n stand for the checkpointed chain (empty: the compiled one).
#[cfg(feature = "test-hooks")]
pub fn set_test_checkpoints(ids: Vec<BlockId>) {
    *TEST_CHECKPOINTS.write().unwrap_or_else(|e| e.into_inner()) = ids;
}

/// Whether the block `id` at `height` is on the checkpointed main chain.
pub fn assumed_valid(height: u64, id: &BlockId) -> bool {
    #[cfg(feature = "test-hooks")]
    {
        let t = TEST_CHECKPOINTS.read().unwrap_or_else(|e| e.into_inner());
        if !t.is_empty() {
            return height.checked_sub(1).and_then(|i| t.get(i as usize)) == Some(id);
        }
    }
    let Some(i) = height.checked_sub(1).and_then(|i| usize::try_from(i).ok()).and_then(|i| i.checked_mul(32)) else { return false };
    CHECKPOINTS_MAIN.get(i..i + 32).is_some_and(|p| p == &id[..32])
}

/// The highest checkpointed height.
pub fn checkpoint_height() -> u64 {
    #[cfg(feature = "test-hooks")]
    {
        let t = TEST_CHECKPOINTS.read().unwrap_or_else(|e| e.into_inner());
        if !t.is_empty() {
            return t.len() as u64;
        }
    }
    (CHECKPOINTS_MAIN.len() / 32) as u64
}

/// Most disconnected blocks whose payments a reorganization hands back to the mempool. Past
/// that the wallets resubmit their own.
const RETURNED_BLOCKS: usize = 64;
/// Statement and proof bytes of the payments handed back after a reorganization, at most.
const RETURNED_BYTES: usize = 64 << 20;

#[derive(Default)]
struct RecentHeaders {
    set: HashSet<[u8; 64]>,
    order: VecDeque<[u8; 64]>,
}

impl RecentHeaders {
    fn insert(&mut self, commitment: [u8; 64]) {
        if !self.set.insert(commitment) {
            return;
        }
        self.order.push_back(commitment);
        if self.order.len() > RECENT_HEADERS {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
    }
}

/// One payment proof of a block to verify before the block is connected: position in the
/// block, verifier and the ledger's context.
type ProofJob = (usize, Arc<Remembering>, TransportContext);

/// `body` without its proofs (what the witness index reads).
fn strip_proofs(body: &BlockBody) -> BlockBody {
    let payments = body.payments.iter().map(|p| PaymentTx { statement: p.statement.clone(), proof: vec![], ..*p }).collect();
    BlockBody { header_commitment: body.header_commitment, reward_outputs: body.reward_outputs.clone(), payments, reward_openings: body.reward_openings.clone(), aggregate: None }
}

/// Active blocks below the tip whose bodies the ledger keeps in memory; older ones are read
/// back from the block store when a reorganization needs them.
pub const BODIES_HELD: u64 = 2;

/// Directory, under the node directory, of the cached verifier commitments.
pub const VERIFIER_CACHE: &str = "verifier-cache";

/// Proofs of a block verified at once, outside the node lock.
const PROOF_THREADS: usize = 4;

/// The proofs of a block on top of the tip that are not yet known to verify
/// ([`Node::block_proofs`]). Run them without the node lock; `submit_incoming` then finds them
/// remembered. A proof that fails here fails there again, and the ledger's verdict is the one
/// that counts.
#[derive(Default)]
pub struct ProofWork {
    payments: Vec<ProofJob>,
    stake: Vec<crate::stake_gate::Job>,
    /// The block's root, with its statement digest.
    root: Option<(Arc<crate::aggregation::RememberingRoot>, Digest64)>,
}

impl ProofWork {
    pub fn is_empty(&self) -> bool {
        self.payments.is_empty() && self.stake.is_empty() && self.root.is_none()
    }

    /// Verify every proof of `block`, up to [`PROOF_THREADS`] at a time.
    pub fn run(&self, block: &Incoming) {
        let total = self.payments.len() + self.stake.len() + usize::from(self.root.is_some());
        if total == 0 {
            return;
        }
        let next = AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..total.min(PROOF_THREADS) {
                s.spawn(|| loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if let Some((index, verifier, context)) = self.payments.get(i) {
                        let (tx, d) = (&block.body.payments[*index], &block.digest.payments[*index]);
                        let _ = verifier.verify_hashed(&tx.statement, &tx.proof, (&d.statement, &d.proof), context);
                    } else if let Some(job) = self.stake.get(i - self.payments.len()) {
                        let _ = job.run();
                    } else if let (Some((verifier, digest)), Some(section), true) = (&self.root, &block.body.aggregate, i == total - 1) {
                        let _ = z0_ledger::aggregate::RootProofVerifier::verify(verifier.as_ref(), digest, section.count, &section.root_proof);
                    } else {
                        break;
                    }
                });
            }
        });
    }

    /// Take every proof of `block` as verified without running it: only for a block whose id
    /// is on the checkpointed chain ([`assumed_valid`]).
    pub fn assume(&self, block: &Incoming) {
        for (index, verifier, context) in &self.payments {
            let d = &block.digest.payments[*index];
            verifier.assume(&TxDigests { statement: d.statement, proof: d.proof }, context);
        }
        for job in &self.stake {
            job.assume();
        }
        if let (Some((verifier, digest)), Some(section)) = (&self.root, &block.body.aggregate) {
            verifier.assume(digest, section.count, &section.root_proof);
        }
    }

    /// Take the payment proofs `block` leaves out as verified (its epoch root attests them,
    /// [`Node::root_covers`]) and leave the rest of the work.
    pub fn assume_payments(mut self, block: &Incoming) -> Self {
        let (dropped, kept) = std::mem::take(&mut self.payments).into_iter().partition(|(index, _, _)| block.body.payments[*index].proof.is_empty());
        self.payments = kept;
        for (index, verifier, context) in dropped {
            let d = &block.digest.payments[index];
            verifier.assume(&TxDigests { statement: d.statement, proof: d.proof }, &context);
        }
        self
    }

    /// Submit `block` with the stake calls verified by [`ProofWork::run`] taken as verified.
    pub fn submit(&self, node: &mut Node, block: Incoming, now: u64) -> Result<(Submitted, PendingSync), NodeError> {
        if self.stake.is_empty() {
            node.submit_incoming(block, now)
        } else {
            crate::stake_gate::with_remembered(|| node.submit_incoming(block, now))
        }
    }
}

/// A configured payment suite beyond suite 1 (network.json `payment_suites`).
#[derive(Clone)]
pub struct NodeSuite {
    pub suite: u16,
    pub name: String,
    /// `pa2-d2` / `pa2-v1` / `pa2-d2-pqzk` / `pa2-v1-pqzk`.
    pub kind: String,
    /// Pinned SHA3-512 of the suite's key manifest (lowercase hex).
    pub manifest_sha3_512: String,
    /// Proof parameter set the keys were made for (a wallet's prover must match it).
    pub params_id: String,
    pub protocol_version: u32,
    pub activation_height: u64,
    pub sunset_height: Option<u64>,
    pub verifier: Arc<dyn PaymentProofVerifier>,
}

impl NodeSuite {
    pub fn active_at(&self, height: u64) -> bool {
        self.activation_height <= height && self.sunset_height.is_none_or(|s| height < s)
    }
}

/// The payment-air suite verifier, pinned keys per shape: the upstream build (`pa2-d2` /
/// `pa2-v1`) or the zero-knowledge build (`pa2-d2-pqzk` / `pa2-v1-pqzk`).
#[cfg(any(feature = "payment-air", feature = "pqzk"))]
macro_rules! payment_air_suite {
    ($krate:ident, $name:ident, $load:ident, $feature:literal) => {
        struct $name($krate::suite::SuiteVerifier);

        impl PaymentProofVerifier for $name {
            fn verify(&self, statement: &[u8], proof: &[u8], context: &TransportContext) -> Result<(), String> {
                self.0.verify(statement, proof, context)
            }

            fn public_values(&self, statement: &[u8], context: &TransportContext) -> Result<Vec<u32>, String> {
                self.0.public_values(statement, context)
            }
        }

        /// `maturity`: the profile's reward maturity; the key manifest's (`maturity` line,
        /// absent = 10,080) must equal it, so a main node needs main keys. Refusing to start
        /// beats refusing every reward spend later.
        ///
        /// `note_version`: the network's note version; the key manifest's (`note 3` line,
        /// absent = 2) must equal it for the same reason: keys for the other note version
        /// refuse every payment.
        fn $load(pins: &crate::params::PaymentSuitePins, dir: &Path, maturity: u64, note_version: u16) -> Result<Arc<dyn PaymentProofVerifier>, NodeError> {
            if $krate::PARAMS_ID != crate::params::payment_kind_params_id(&pins.kind).unwrap_or_default() {
                return Err(NodeError::Params(format!(
                    "payment_suites[suite {}]: this z0d's `{}` build proves params `{}`, kind `{}` needs `{}`; refusing to start",
                    pins.suite, $feature, $krate::PARAMS_ID, pins.kind, crate::params::payment_kind_params_id(&pins.kind).unwrap_or_default()
                )));
            }
            let mode = $krate::suite::kind_mode(&pins.kind).ok_or_else(|| {
                NodeError::Params(format!("payment_suites[suite {}]: this z0d's `{}` build does not verify kind `{}`; refusing to start", pins.suite, $feature, pins.kind))
            })?;
            let keys = dir.join(&pins.keys);
            let v = $krate::suite::SuiteVerifier::load_cached(&keys, &pins.manifest_sha3_512, mode, Some(&dir.join(VERIFIER_CACHE)))
                .map_err(|e| NodeError::Params(format!("payment_suites[suite {}] {}: {e}; refusing to start", pins.suite, keys.display())))?;
            if v.maturity != maturity {
                return Err(NodeError::Params(format!(
                    "payment_suites[suite {}]: the key manifest is for reward maturity {}, this network needs {} (a main manifest starts with `maturity {maturity}`; the dev one has no such line); refusing to start",
                    pins.suite, v.maturity, maturity
                )));
            }
            if v.note_version != note_version {
                return Err(NodeError::Params(format!(
                    "payment_suites[suite {}]: the key manifest is for note version {}, this network has note version {note_version} (a manifest for note version 3 has the line `note 3`); refusing to start",
                    pins.suite, v.note_version
                )));
            }
            Ok(Arc::new($name(v)))
        }
    };
}

#[cfg(feature = "payment-air")]
payment_air_suite!(payment_air, PaymentAirVerifier, upstream_suite_verifier, "payment-air");
#[cfg(feature = "pqzk")]
payment_air_suite!(payment_air_zk, PaymentAirZkVerifier, pqzk_suite_verifier, "pqzk");

#[cfg(not(feature = "payment-air"))]
fn upstream_suite_verifier(pins: &crate::params::PaymentSuitePins, _: &Path, _: u64, _: u16) -> Result<Arc<dyn PaymentProofVerifier>, NodeError> {
    Err(NodeError::Params(format!(
        "network.json configures payment suite {} ({}) but this z0d was built without the `payment-air` feature; refusing to start",
        pins.suite, pins.kind
    )))
}

#[cfg(not(feature = "pqzk"))]
fn pqzk_suite_verifier(pins: &crate::params::PaymentSuitePins, _: &Path, _: u64, _: u16) -> Result<Arc<dyn PaymentProofVerifier>, NodeError> {
    Err(NodeError::Params(format!(
        "network.json configures payment suite {} ({}) but this z0d was built without the `pqzk` feature; refusing to start",
        pins.suite, pins.kind
    )))
}

/// The verifier of a checked suite: the zero-knowledge build for the `-pqzk` kinds.
pub(crate) fn suite_verifier(pins: &crate::params::PaymentSuitePins, dir: &Path, maturity: u64, note_version: u16) -> Result<Arc<dyn PaymentProofVerifier>, NodeError> {
    if crate::params::PaymentKind::parse(&pins.kind).is_some_and(crate::params::PaymentKind::zero_knowledge) {
        pqzk_suite_verifier(pins, dir, maturity, note_version)
    } else {
        upstream_suite_verifier(pins, dir, maturity, note_version)
    }
}

/// Makes a payment suite's verifier from its pins instead of its key directory (test hook).
pub type SuiteLoader = dyn Fn(&crate::params::PaymentSuitePins) -> Arc<dyn PaymentProofVerifier> + Send + Sync;

/// Suites of network.json `payment_suites` with the forks applied (checked, keys loaded and
/// pinned).
fn configured_suites(params: &NetworkParams, dir: &Path, loader: Option<&SuiteLoader>) -> Result<Vec<NodeSuite>, NodeError> {
    let chain_pv = params.chain().protocol_version;
    let mut out: Vec<NodeSuite> = vec![];
    for pins in &params.effective_payment_suites().map_err(NodeError::Params)? {
        pins.check().map_err(NodeError::Params)?;
        let pv = pins.protocol_version.unwrap_or(chain_pv);
        if out.iter().any(|s| s.suite == pins.suite && s.protocol_version == pv) {
            return Err(NodeError::Params(format!("payment_suites: suite {} listed twice", pins.suite)));
        }
        out.push(NodeSuite {
            suite: pins.suite,
            name: pins.name.clone(),
            kind: pins.kind.clone(),
            manifest_sha3_512: pins.manifest_sha3_512.trim().to_ascii_lowercase(),
            params_id: pins.params_id.clone(),
            protocol_version: pv,
            activation_height: pins.activation_height,
            sunset_height: pins.sunset_height,
            verifier: match loader {
                Some(load) => load(pins),
                None => suite_verifier(pins, dir, params.emission().reward_maturity_blocks, params.note_version())?,
            },
        });
    }
    Ok(out)
}

/// Suite 1 has no verifier in z0d: network.json `payments` (the old OpenVM pins) is refused.
fn configured_verifier(params: &NetworkParams, _: &Path) -> Result<Option<Arc<dyn PaymentProofVerifier>>, NodeError> {
    match params.payments {
        None => Ok(None),
        // Refusing to start beats silently rejecting blocks with payments that peers accept.
        Some(_) => Err(NodeError::Params(
            "network.json configures `payments` (the OpenVM verifier), which z0d no longer supports; use payment_suites; refusing to start".into(),
        )),
    }
}

/// The consensus issuance rule of a network: 60/30/10 on dev, emission v2 (founders'
/// reward and genesis premine on top) on main and test.
pub enum Issuance {
    Dev(SplitIssuance),
    V2(EmissionIssuance),
}

impl Issuance {
    pub fn for_params(params: &NetworkParams) -> Result<Self, NodeError> {
        let c = params.chain();
        let split = SplitIssuance {
            chain_id: c.chain_id,
            protocol_version: c.protocol_version,
            development_capability: params.development_capability_bytes().map_err(NodeError::Params)?,
        };
        Ok(match params.v2_capabilities().map_err(NodeError::Params)? {
            None => Self::Dev(split),
            Some((launch_reserve, founders)) => Self::V2(EmissionIssuance { split, emission: params.emission(), founders, launch_reserve }),
        })
    }

    /// Template notes for a block at `height` (see `SplitIssuance` / `EmissionIssuance`).
    pub fn rewards_for_budget_with_fees(
        &self,
        height: u64,
        budget: &z0_ledger::z0_core::BlockBudget,
        fees: u64,
        miner: &[u8],
        seed: &[u8],
    ) -> Result<(Vec<z0_relation::Digest64>, Vec<Vec<u8>>), String> {
        match self {
            Self::Dev(r) => r.rewards_for_budget_with_fees(height, budget, fees, miner, seed),
            Self::V2(r) => r.rewards_for_budget_with_fees(height, budget, fees, miner, seed),
        }
    }

    /// As `rewards_for_budget_with_fees`, with the miner amount split over `payouts`
    /// (capability, atoms) and the rest to `miner`. The dev rule pays one miner note.
    pub fn rewards_for_budget_with_payouts(
        &self,
        height: u64,
        budget: &z0_ledger::z0_core::BlockBudget,
        fees: u64,
        miner: &[u8],
        payouts: &[(Vec<u8>, u64)],
        credits: &[(z0_relation::RegistryHandle, u64)],
        seed: &[u8],
    ) -> Result<(Vec<z0_relation::Digest64>, Vec<Vec<u8>>), String> {
        match self {
            Self::Dev(r) if payouts.is_empty() && credits.is_empty() => r.rewards_for_budget_with_fees(height, budget, fees, miner, seed),
            Self::Dev(_) => Err("this network pays one miner note per block".into()),
            Self::V2(r) => r.rewards_for_budget_with_credits(height, budget, fees, miner, payouts, credits, seed),
        }
    }

    pub fn into_policy(self) -> Box<dyn RewardPolicy> {
        match self {
            Self::Dev(r) => Box::new(r),
            Self::V2(r) => Box::new(r),
        }
    }
}

pub fn issuance(params: &NetworkParams) -> Result<Issuance, NodeError> {
    Issuance::for_params(params)
}

/// The chain (ledger and work rules) a network.json defines, before any block: emission v2
/// networks get their genesis premine here (seeded by the genesis header commitment, so every
/// node builds the same notes). Payments are refused (no verifier); suites, finality and
/// anchoring do not change the genesis.
pub fn genesis_chain(
    params: &NetworkParams,
    chain_params: ChainParams,
    verifier: Box<dyn PaymentProofVerifier>,
    rewards: Box<dyn RewardPolicy>,
) -> Result<Chain, NodeError> {
    let mut chain = Chain::new(chain_params, params.work(), verifier, rewards).map_err(|e| NodeError::Params(e.to_string()))?;
    // Note version and address registry (network.json; absent = version 2 and no registry).
    // Before the genesis emission: its notes have the chain's note version.
    if let Some(v) = params.note_version {
        chain.set_note_version(v).map_err(|e| NodeError::Params(format!("note_version: {e:?}")))?;
    }
    if let Some(r) = &params.registry {
        chain.set_registry(r.params()).map_err(|e| NodeError::Params(format!("registry: {e:?}")))?;
    }
    if let Some(f) = params.free_registration_pins().map_err(NodeError::Params)? {
        chain.set_free_registration(f.params()).map_err(|e| NodeError::Params(format!("free_registration: {e:?}")))?;
    }
    if let Some(f) = &params.fee_floor {
        chain.set_fee_floor(f.params()).map_err(|e| NodeError::Params(format!("fee_floor: {e:?}")))?;
    }
    if let Some(a) = &params.reward_accounts {
        chain.set_reward_accounts(a.params()).map_err(|e| NodeError::Params(format!("reward_accounts: {e:?}")))?;
    }
    chain.set_block_limits(crate::profile::block_limits(params)).map_err(|e| NodeError::Params(format!("block limits: {e:?}")))?;
    // Anchor eligibility uses the depth rule on each block's own branch (consensus), the same
    // depth the node finalizes by.
    chain.set_finality_depth(params.finality_depth).map_err(|e| NodeError::Params(format!("finality depth: {e:?}")))?;
    if let Some(h) = params.state_commit_height().map_err(NodeError::Params)? {
        chain.set_state_commitments(h).map_err(|e| NodeError::Params(format!("state commitments: {e:?}")))?;
    }
    if let Issuance::V2(r) = issuance(params)? {
        let seed = Chain::genesis_commitment(chain.work_params());
        let (outputs, openings) = r.genesis_rewards(&seed).map_err(NodeError::Params)?;
        // A note version 3 chain carries the premine opening without its capability.
        let openings = chain.ledger().compact_reward_openings(openings);
        chain.set_genesis_emission(r.emission, outputs, openings).map_err(|e| NodeError::Params(format!("genesis emission: {e:?}")))?;
    } else if params.dev_long_claim_window || params.dev_duty_weighted_claims {
        chain.set_emission(params.emission()).map_err(|e| NodeError::Params(format!("emission: {e:?}")))?;
    }
    Ok(chain)
}

/// The genesis block id of a network.json (what `z0d genesis` prints).
pub fn genesis_id(params: &NetworkParams) -> Result<BlockId, NodeError> {
    let rewards = issuance(params)?.into_policy();
    Ok(genesis_chain(params, params.chain(), Box::new(NoPaymentsYet), rewards)?.ledger().genesis_id())
}

#[derive(Debug)]
pub enum NodeError {
    Store(StoreError),
    /// A stored block failed validation on replay (corruption or changed rules).
    Replay { index: usize, error: ChainError },
    Params(String),
    BadEncoding(&'static str),
    Rejected(ChainError),
    /// A disk write failed after the chain accepted a block; restart to resync from disk.
    Poisoned,
    /// The checkpoint cannot be used (opening falls back to a full replay).
    Checkpoint(String),
    /// The conflicting finality alarm is raised: no block is followed until the operator
    /// clears it (`conflict`).
    FinalityConflict,
    /// A block of a branch that forks from the checkpointed chain at or below its height, on a
    /// pruning node of that chain (see `Node::conflicts_with_checkpoints`). Not the sender's
    /// fault: the branch may be valid elsewhere.
    OffCheckpoint,
    /// The family's next block could not carry a time within the future limit of this node's
    /// clock before `until` (unix seconds): a template now would only be deferred.
    FamilyResting { until: u64 },
}

impl From<StoreError> for NodeError {
    fn from(e: StoreError) -> Self {
        NodeError::Store(e)
    }
}

/// What a template selection was made from.
#[derive(Clone, PartialEq, Eq)]
struct TemplateKey {
    tip: BlockId,
    height: u64,
    mempool: u64,
    stake: u64,
    votes: u64,
}

/// The transactions of the next block as last selected, with the digests the body root is
/// built from and the fees they pay.
struct TemplateSelection {
    key: TemplateKey,
    /// Names these transactions: the body root of a block with them and no rewards.
    id: Digest64,
    payments: Vec<Arc<z0_ledger::PaymentTx>>,
    stake: Vec<StakeTx>,
    aggregate: Option<z0_ledger::aggregate::AggregateSection>,
    payment_digests: Vec<TxDigests>,
    stake_digests: Vec<TxDigests>,
    fees: u64,
}

impl TemplateSelection {
    /// The body with `rewards` and these transactions, without the bytes of statements and
    /// proofs: enough for the body root when their digests are supplied.
    fn outline(&self, (reward_outputs, reward_openings): (Vec<Digest64>, Vec<Vec<u8>>)) -> BlockBody {
        let bare = |t: &Arc<z0_ledger::PaymentTx>| z0_ledger::PaymentTx { statement: vec![], proof: vec![], reference_height: t.reference_height, proof_suite: t.proof_suite };
        BlockBody { header_commitment: [0; 64], reward_outputs, payments: self.payments.iter().map(bare).collect(), reward_openings, aggregate: self.aggregate.clone() }
    }
}

/// The transactions several templates share (`Node::template_split`).
#[derive(Clone)]
pub struct TemplateTxs(Arc<TemplateSelection>);

impl TemplateTxs {
    pub fn id(&self) -> &Digest64 {
        &self.0.id
    }

    pub fn payments(&self) -> usize {
        self.0.payments.len()
    }

    pub fn stake(&self) -> usize {
        self.0.stake.len()
    }

    /// Bytes of their two parts of the block body.
    pub fn bytes(&self) -> usize {
        let s = &self.0;
        let list = 4 + s.payments.iter().map(|t| 24 + t.statement.len() + t.proof.len()).sum::<usize>();
        list + self.tail().len()
    }

    fn tail(&self) -> Vec<u8> {
        let outline = self.0.outline(Default::default());
        z0_ledger::encode_transaction_parts(&outline.payments, &self.0.stake, self.0.aggregate.as_ref()).1
    }

    /// Their two parts of the block body (`z0_ledger::encode_transaction_parts`).
    pub fn parts(&self) -> (Vec<u8>, Vec<u8>) {
        let payments: Vec<z0_ledger::PaymentTx> = self.0.payments.iter().map(|t| (**t).clone()).collect();
        z0_ledger::encode_transaction_parts(&payments, &self.0.stake, self.0.aggregate.as_ref())
    }

    /// The whole body with the reward parts of one template.
    pub fn body(&self, head: &[u8], openings: &[u8]) -> Vec<u8> {
        let (payments, tail) = self.parts();
        [head, &payments, openings, &tail].concat()
    }
}

/// Transactions of handed out split templates kept for `submitblock`.
const KEPT_TEMPLATE_TXS: usize = 64;

/// A block template for one proof family.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateInfo {
    pub family: ProofFamily,
    pub height: u64,
    pub header: ChildHeader,
    pub body: BlockBody,
    /// Stake transactions of the block (bound into `header.body_root`).
    pub stake: Vec<StakeTx>,
    /// The seal commitment (child header aux hash).
    pub commitment: [u8; 32],
    /// Big-endian target of this family for the block.
    pub target_be: [u8; 32],
    /// Parent anchoring: relayed headers bound into the header (the seal must carry them).
    pub relay: Vec<RelayBatch>,
    /// Parent anchoring: declared anchors (kind 0 parent / 1 co-child, registry id).
    pub declared: Vec<(u8, u8)>,
    /// Payouts left out of this block because their address is not registered.
    pub skipped: Vec<SkippedPayout>,
}

/// A `payouts` entry the template does not pay: the caller pays it another way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedPayout {
    pub to: String,
    pub atoms: u64,
    pub credit: bool,
    pub reason: String,
}

impl TemplateInfo {
    /// Canonical body bytes for `submitblock`, including the stake section.
    pub fn body_bytes(&self) -> Vec<u8> {
        encode_block_body(&self.body, &self.stake)
    }
}

/// Reorganizations since start (`getfinality.reorg`). Depth is not finality, so one deeper
/// than the depth hint is possible; it is counted here for operators to alarm on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReorgStats {
    pub count: u64,
    /// Reorganizations deeper than the depth hint.
    pub deep_count: u64,
    pub deepest: u64,
    pub last: Option<z0_mining::Reorg>,
    /// Blocks refused because their branch forks below the reorg horizon.
    pub beyond_horizon: u64,
}

pub struct Node {
    params: NetworkParams,
    chain: Chain,
    /// A branch that beats the tip while the ledger lacks some of its bodies.
    following: Option<BlockId>,
    /// Peers are to be asked for the blocks after this one (`take_refetch`).
    refetch: Option<BlockId>,
    reorgs: ReorgStats,
    store: BlockStore,
    last_time: u64,
    poisoned: bool,
    /// Every stored block by id: its height and where it lives in the block store. Bodies stay
    /// on disk and are read back through `reader`.
    blocks: BlockIndex,
    /// Where the archived best-chain blocks are stored, by height.
    refs: ArchivedRefs,
    /// What a checkpoint is bound to, and the tip height of the last one written.
    binding: z0_relation::Digest64,
    checkpointed: u64,
    checkpoint_every: u64,
    /// A checkpoint taken by `submit_incoming`, written after the lock is released.
    checkpoint_due: Option<checkpoint::Due>,
    checkpoints_taken: u64,
    checkpoint_writer: Arc<checkpoint::Writer>,
    dir: std::path::PathBuf,
    reader: Arc<BlockReader>,
    /// Suite 1 verifier. `None`: suite-1 payments refused (no verifier configured).
    verifier: Option<Arc<Remembering>>,
    /// Payment suites >= 2 (network.json `payment_suites`).
    suites: Vec<NodeSuite>,
    /// The verifiers of `suites`, same order (each `NodeSuite::verifier` is this object).
    suite_verifiers: Vec<Arc<Remembering>>,
    recent_headers: RecentHeaders,
    /// Stake suites >= 2 (network.json `stake_suites`), as registered in the ledger.
    stake_suites: Vec<crate::stake_suites::NodeStakeSuite>,
    mempool: Mempool,
    /// Admitted stake transactions (`staking`).
    stake_pool: StakePool,
    /// Admitted finality votes (`votes`).
    vote_pool: VotePool,
    /// Best-chain note/origin leaves for wallet witness paths (`witness`).
    leaves: LeafIndex,
    /// Set if the leaf index ever disagrees with the ledger; witness RPCs then refuse.
    leaves_error: Option<String>,
    /// Parent anchoring: admitted relay headers per anchor chain (the node's header feed,
    /// `submitparentheaders`), offered to templates until relayed on the tip.
    relay_pool: HashMap<u8, Vec<Vec<u8>>>,
    /// Handles whose reward account a template should claim (`request_claim`).
    claim_requests: std::collections::BTreeSet<z0_relation::RegistryHandle>,
    /// What the header feed of each anchor chain last did, and the last block refused per
    /// family index (`stall`).
    feeds: HashMap<u8, FeedState>,
    block_refusals: Vec<Option<Refused>>,
    /// The conflicting finality alarm (`conflict`).
    watch: crate::conflict::ConflictWatch,
    /// Proves the roots templates fold payments under while aggregation is active.
    root_worker: Option<crate::aggregation::RootWorker>,
    /// The root verifier shared with the ledger, for blocks' roots verified ahead.
    root_check: Option<Arc<crate::aggregation::RememberingRoot>>,
    /// Payments of disconnected blocks, for `return_folded`.
    folded_back: Vec<z0_ledger::PaymentTx>,
    /// The transactions the last template took, kept while nothing they were chosen from
    /// changes: a pool asks for a template per miner on every block.
    template_cache: Mutex<Option<Arc<TemplateSelection>>>,
    /// The transactions of split templates for the current tip and its parent, oldest first.
    /// A payment in several of them is held once.
    template_txs: Mutex<VecDeque<Arc<TemplateSelection>>>,
    /// Co-child anchor chains whose relayed tip was last seen too old (`note_relay_ages`).
    stale_relays: std::collections::BTreeSet<u8>,
    /// Blocks below the tip before proofs may be dropped (`crate::prune`); `None`: keep all.
    prune_depth: Option<u64>,
    /// Proofs may also go above the checkpoint, below the finalized height (`--prune-depth`).
    prune_past_checkpoint: bool,
    /// On an archive node whose store was pruned before: the lowest height from which the best
    /// chain has all its proofs. 0 when none were dropped.
    whole_from: u64,
    statements: Arc<crate::statements::StatementsIndex>,
    /// Epoch roots: the rules of the network and the packages held (`crate::epochs`).
    epochs: Arc<crate::epochs::EpochRoots>,
}

pub struct OpenReport {
    pub replayed: usize,
    pub truncated_tail: bool,
    /// Tip height of the checkpoint opening started from.
    pub checkpoint: Option<u64>,
}

/// What z0d prints while it replays its block store, followed by the share done ("37%").
pub const LOADING_LINE: &str = "z0d: loading blocks ";

impl Node {
    /// Open the node in `dir` (creating a dev `network.json` and `blocks.z0` on first start;
    /// an existing `genesis.json` or `network.json` wins) and
    /// replay every stored block through full validation.
    pub fn open(dir: &Path, now: u64) -> Result<(Self, OpenReport), NodeError> {
        Self::open_with(dir, NetworkParams::dev(now))
    }

    /// Open the node of an initialised data directory (`genesis.json` or `network.json`). It
    /// never creates parameters: z0d uses it for main and test, whose genesis values come only
    /// from `z0d genesis`.
    pub fn open_existing(dir: &Path) -> Result<(Self, OpenReport), NodeError> {
        let params = NetworkParams::load(dir)
            .map_err(|e| NodeError::Params(e.to_string()))?
            .ok_or_else(|| NodeError::Params(format!("{} holds no genesis.json and no network.json", dir.display())))?;
        Self::open_with(dir, params)
    }

    /// As `open`, creating `network.json` from `initial` if it does not exist yet.
    /// Payments are enabled only if network.json has `payment_suites`.
    pub fn open_with(dir: &Path, initial: NetworkParams) -> Result<(Self, OpenReport), NodeError> {
        let params = Self::load_params(dir, initial)?;
        let verifier = configured_verifier(&params, dir)?;
        Self::open_checkpointed(dir, params, verifier, None, None)
    }

    /// Open from the checkpoint if it can be used, else by a full replay.
    fn open_checkpointed(
        dir: &Path,
        params: NetworkParams,
        verifier: Option<Arc<dyn PaymentProofVerifier>>,
        loader: Option<Arc<SuiteLoader>>,
        root: Option<Arc<crate::aggregation::RootLoader>>,
    ) -> Result<(Self, OpenReport), NodeError> {
        let attempt = |from_checkpoint| {
            let (chain, rewards) = (params.chain(), issuance(&params)?.into_policy());
            Self::open_parts(dir, params.clone(), chain, verifier.clone(), (loader.as_deref(), root.as_deref()), rewards, from_checkpoint)
        };
        match attempt(true) {
            Err(NodeError::Checkpoint(why)) => {
                eprintln!("z0d: checkpoint not used ({why}); replaying the block store");
                checkpoint::remove(dir);
                attempt(false)
            }
            r => r,
        }
    }

    /// As `open_with`, with payments verified by `verifier` instead of network.json pins (for
    /// embedding and tests; the verifier must pin its own key/program material).
    pub fn open_with_verifier(
        dir: &Path,
        initial: NetworkParams,
        verifier: Arc<dyn PaymentProofVerifier>,
    ) -> Result<(Self, OpenReport), NodeError> {
        let params = Self::load_params(dir, initial)?;
        Self::open_checkpointed(dir, params, Some(verifier), None, None)
    }

    /// TEST HOOK (feature `test-hooks`, never in z0d): open with every payment suite's verifier
    /// made by `loader` instead of its key directory. Suites, windows and forks are the
    /// configured ones.
    #[cfg(feature = "test-hooks")]
    pub fn open_with_suite_loader(dir: &Path, initial: NetworkParams, loader: Arc<SuiteLoader>) -> Result<(Self, OpenReport), NodeError> {
        let params = Self::load_params(dir, initial)?;
        Self::open_checkpointed(dir, params, None, Some(loader), None)
    }

    /// TEST HOOK (feature `test-hooks`, never in z0d): as `open_with_suite_loader`, with the
    /// root verifier of the aggregation rules made by `root`.
    #[cfg(feature = "test-hooks")]
    pub fn open_with_loaders(dir: &Path, initial: NetworkParams, loader: Arc<SuiteLoader>, root: Arc<crate::aggregation::RootLoader>) -> Result<(Self, OpenReport), NodeError> {
        let params = Self::load_params(dir, initial)?;
        Self::open_checkpointed(dir, params, None, Some(loader), Some(root))
    }

    /// TEST HOOK (feature `test-hooks`, never in z0d): as `open_existing`, replaying the block
    /// store under the merged-mining lock `lock` whatever the network's own.
    #[cfg(feature = "test-hooks")]
    pub fn open_existing_with_aux_lock(dir: &Path, lock: crate::params::AuxLockPins) -> Result<(Self, OpenReport), NodeError> {
        checkpoint::remove(dir);
        AUX_LOCK_OVERRIDE.with(|l| l.set(Some(lock)));
        let r = Self::open_existing(dir);
        AUX_LOCK_OVERRIDE.with(|l| l.set(None));
        r
    }

    /// TEST HOOK (feature `test-hooks`, never in z0d): open with overridden ledger chain
    /// parameters and reward policy, so a test can rebuild a fixture's ledger state
    /// (its chain id / validation tag and synthetic reward notes) under real PoW headers.
    /// The payment verifier still comes from network.json pins.
    #[cfg(feature = "test-hooks")]
    pub fn open_test_fixture(
        dir: &Path,
        initial: NetworkParams,
        chain: ChainParams,
        rewards: Box<dyn RewardPolicy>,
    ) -> Result<(Self, OpenReport), NodeError> {
        let params = Self::load_params(dir, initial)?;
        let verifier = configured_verifier(&params, dir)?;
        checkpoint::remove(dir);
        Self::open_parts(dir, params, chain, verifier, (None, None), rewards, false)
    }

    /// As [`Self::open_test_fixture`], from the checkpoint in `dir`; a checkpoint that does
    /// not load is an error.
    #[cfg(feature = "test-hooks")]
    pub fn resume_test_fixture(
        dir: &Path,
        initial: NetworkParams,
        chain: ChainParams,
        rewards: Box<dyn RewardPolicy>,
    ) -> Result<(Self, OpenReport), NodeError> {
        let params = Self::load_params(dir, initial)?;
        let verifier = configured_verifier(&params, dir)?;
        Self::open_parts(dir, params, chain, verifier, (None, None), rewards, true)
    }

    fn load_params(dir: &Path, initial: NetworkParams) -> Result<NetworkParams, NodeError> {
        std::fs::create_dir_all(dir).map_err(|e| NodeError::Store(StoreError::Io(e)))?;
        let params = NetworkParams::load_or_create_with(dir, initial).map_err(|e| NodeError::Params(e.to_string()))?;
        // Every consensus value a profile fixes must be the profile's (main, test, and dev
        // networks with mainnet rules).
        for w in crate::profile::check(&params).map_err(NodeError::Params)? {
            eprintln!("z0d: {w}");
        }
        crate::profile::check_packages(&params).map_err(NodeError::Params)?;
        params.check_protocol().map_err(NodeError::Params)?;
        Ok(params)
    }

    fn open_parts(
        dir: &Path,
        params: NetworkParams,
        chain_params: ChainParams,
        verifier: Option<Arc<dyn PaymentProofVerifier>>,
        (loader, root): (Option<&SuiteLoader>, Option<&crate::aggregation::RootLoader>),
        rewards: Box<dyn RewardPolicy>,
        from_checkpoint: bool,
    ) -> Result<(Self, OpenReport), NodeError> {
        // The mempool and the ledger share each verifier, so a proof verified at admission
        // is remembered when its block is connected.
        let verifier = verifier.map(|v| Arc::new(Remembering::new(v)));
        let ledger_verifier: Box<dyn PaymentProofVerifier> = match &verifier {
            Some(v) => Box::new(SharedVerifier(v.clone())),
            None => Box::new(NoPaymentsYet),
        };
        let mut suites = configured_suites(&params, dir, loader)?;
        let suite_verifiers: Vec<Arc<Remembering>> = suites.iter().map(|s| Arc::new(Remembering::new(s.verifier.clone()))).collect();
        for (s, v) in suites.iter_mut().zip(&suite_verifiers) {
            s.verifier = v.clone() as Arc<dyn PaymentProofVerifier>;
        }
        let protocol_version = chain_params.protocol_version;
        let mut chain = genesis_chain(&params, chain_params, ledger_verifier, rewards)?;
        if !suites.is_empty() {
            // Suite 1 keeps the verifier above, active from genesis; the others as configured.
            let suite1: Box<dyn PaymentProofVerifier> = match &verifier {
                Some(v) => Box::new(SharedVerifier(v.clone())),
                None => Box::new(NoPaymentsYet),
            };
            let mut registry = vec![z0_ledger::PaymentSuite {
                suite: z0_ledger::DEFAULT_PROOF_SUITE,
                protocol_version,
                activation_height: 0,
                sunset_height: None,
                verifier: suite1,
            }];
            for s in &suites {
                registry.push(z0_ledger::PaymentSuite {
                    suite: s.suite,
                    protocol_version: s.protocol_version,
                    activation_height: s.activation_height,
                    sunset_height: s.sunset_height,
                    verifier: Box::new(SharedVerifier(s.verifier.clone())),
                });
            }
            chain.set_payment_suites(registry).map_err(|e| NodeError::Params(format!("{e:?}")))?;
        }
        // Aggregated payments: refused unless the network has rules and this node a verifier
        // for their root.
        let mut root_check = None;
        if let Some(pins) = params.aggregation_pins().map_err(NodeError::Params)? {
            let verifier = match root {
                Some(load) => load(&pins),
                None => crate::aggregation::root_verifier(&pins, dir)?,
            };
            let shared = Arc::new(crate::aggregation::RememberingRoot::new(verifier));
            let rules = crate::aggregation::rules(&pins, &suites, Box::new(crate::aggregation::SharedRoot(shared.clone())))?;
            root_check = Some(shared);
            chain.set_aggregation(Some(rules)).map_err(|e| NodeError::Params(format!("aggregation: {e:?}")))?;
        }
        // Every stake verifier is wrapped so that admission verifies proofs outside the node
        // lock (`stake_gate`); block connection verifies inline.
        if let Some(stake) = crate::stake_verifier::configured_stake_verifier(&params, dir)? {
            chain.set_stake_verifier(Box::new(Deferring::new(stake))).map_err(|e| NodeError::Params(format!("{e:?}")))?;
        }
        // Stake suites >= 2 (network.json `stake_suites`); suite 1 is the verifier above.
        let (mut stake_registry, stake_suites) = crate::stake_suites::configured_stake_suites(&params, dir)?;
        let mut epoch_stake = Vec::with_capacity(stake_registry.len());
        for s in stake_registry.iter_mut() {
            let inner = Deferring::new(std::mem::replace(&mut s.verifier, Box::new(z0_ledger::NoStakeVerifier)));
            epoch_stake.push((s.suite, inner.plain()));
            s.verifier = Box::new(inner);
        }
        if !stake_registry.is_empty() {
            chain.set_stake_suites(stake_registry).map_err(|e| NodeError::Params(format!("stake_suites: {e:?}")))?;
        }
        if let Some(f) = params.finality_params().map_err(NodeError::Params)? {
            chain.set_finality(f).map_err(|e| NodeError::Params(format!("finality: {e:?}")))?;
        }
        // Parent anchoring (network.json `anchoring`; absent = off, exact pre-anchoring rules).
        if let Some(a) = &params.anchoring {
            // Only dev networks may leave checkpoints unset or exempt QPoW from anchors.
            let dev = crate::profile::Profile::of(&params).map_err(NodeError::Params)? == crate::profile::Profile::Dev;
            let registry = a.params(dev).map_err(NodeError::Params)?;
            chain.set_anchoring(registry).map_err(|e| NodeError::Params(format!("anchoring: {e}")))?;
            let lock = params.aux_lock_pins().map_err(NodeError::Params)?;
            #[cfg(feature = "test-hooks")]
            let lock = AUX_LOCK_OVERRIDE.with(std::cell::Cell::get).or(lock);
            if let Some(lock) = lock {
                chain.set_aux_lock(lock.rule()).map_err(|e| NodeError::Params(format!("aux lock: {e}")))?;
            }
        }
        // Owner-signed registry updates (network.json `governance`; absent = none).
        if let Some(g) = &params.governance {
            let dev = crate::profile::Profile::of(&params).map_err(NodeError::Params)? == crate::profile::Profile::Dev;
            let codec: Arc<dyn z0_mining::governance::ChainSpecCodec> = Arc::new(crate::anchoring::PinsCodec { dev });
            chain.set_governance(g.params().map_err(NodeError::Params)?, Some(codec)).map_err(|e| NodeError::Params(format!("governance: {e:?}")))?;
        }
        let mut last_time = params.genesis_time;
        let by_id = BlockIndex::default();
        let path = dir.join("blocks.z0");
        chain.set_body_source(Box::new(StoreBodies { index: by_id.clone(), path: path.clone() }), BODIES_HELD);
        let store_err = |e: std::io::Error| NodeError::Store(StoreError::Io(e));
        let archive = dir.join("archive");
        let witness = dir.join("witness");
        let binding = checkpoint::binding(&params);
        let saved = if from_checkpoint { checkpoint::read(dir, &binding).map_err(NodeError::Checkpoint)? } else { None };
        let mut leaves = LeafIndex::default();
        let mut refs;
        let mut from = crate::store::MAGIC.len() as u64;
        let mut restored = None;
        match saved {
            Some(cp) => {
                let fail = |e: String| NodeError::Checkpoint(e);
                std::fs::create_dir_all(&archive).map_err(store_err)?;
                chain.restore(&cp.chain, &archive).map_err(fail)?;
                refs = ArchivedRefs::open(&archive.join("refs.col")).map_err(|e| fail(e.to_string()))?;
                refs.truncate(cp.refs).map_err(|e| fail(e.to_string()))?;
                if refs.len() != chain.ledger().archive_base() {
                    return Err(fail("block refs differ from the ledger".into()));
                }
                leaves = LeafIndex::from_parts(chain.ledger(), cp.leaves, &witness).map_err(fail)?;
                for (id, h, r) in cp.blocks {
                    by_id.insert(id, h, r);
                }
                last_time = cp.last_time;
                from = cp.store_end;
                restored = Some(chain.ledger().tip_height());
            }
            None => {
                chain.set_archive(&archive).map_err(|e| NodeError::Params(format!("archive: {e:?}")))?;
                refs = ArchivedRefs::open(&archive.join("refs.col")).map_err(store_err)?;
                refs.truncate(0).map_err(store_err)?;
                leaves.set_dir(&witness);
            }
        }
        let mut recent_headers = RecentHeaders::default();
        // The witness index is built during replay from the bodies in hand (statements only).
        let mut leaves_error = None;
        let disk = StoreBodies { index: by_id.clone(), path: path.clone() };
        let mut replayed = 0usize;
        // A block from the first fork height on that this release refuses was stored by an
        // older one: it and everything stored after it are dropped and fetched again.
        let fork_from = params.first_fork_height().map_err(NodeError::Params)?;
        #[cfg(feature = "test-hooks")]
        let fork_from = AUX_LOCK_OVERRIDE.with(std::cell::Cell::get).map(|l| l.height).into_iter().chain(fork_from).min();
        let mut refused: Option<(u64, u64, BlockId, ChainError)> = None;
        // Streamed: one stored block in memory at a time.
        REPLAYING.with(|r| r.set(true));
        let total = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0).saturating_sub(from);
        let mut shown = 0u64;
        let opened = BlockStore::open_from(&path, from, |r, b| {
            let index = replayed;
            replayed += 1;
            let pct = r.offset.saturating_sub(from).saturating_mul(100) / total.max(1);
            if pct > shown && pct < 100 {
                shown = pct;
                eprintln!("{LOADING_LINE}{pct}%");
            }
            let Opened { header, seal, body, stake, digest, .. } = b;
            let statements = (strip_proofs(&body), stake.iter().map(|t| StakeTx { proof: vec![], ..t.clone() }).collect::<Vec<_>>());
            let seal = BlockSeal::from_bytes(&seal).ok_or(NodeError::BadEncoding("stored seal"))?;
            let at = (header.height, block_id_of_digest(&header.parent, header.height, &digest));
            // Replay uses the block's own time as "local time": the future-time quarantine is
            // a local policy that already passed when the block was first accepted.
            let (id, _) = chain.submit_block_digested(&header, &seal, body, stake, digest, header.time).map_err(|error| {
                if fork_from.is_some_and(|f| at.0 >= f) {
                    refused = Some((r.offset - 8, at.0, at.1, error.clone()));
                }
                NodeError::Replay { index, error }
            })?;
            // Same finality rule as when the block was first accepted. Side bodies stay until
            // the end: every stored block had its parent's body when it was accepted.
            apply_finality(&mut chain);
            prune_reorg_data(&mut chain, REORG_HORIZON, None);
            last_time = last_time.max(header.time);
            by_id.insert(id, header.height, r);
            recent_headers.insert(header.commitment());
            if leaves_error.is_none() {
                let load = |at: &BlockId| if *at == id { Some(statements.clone()) } else { disk.load(at).map(|(body, stake, _)| (body, stake)) };
                leaves_error = leaves.update(chain.ledger(), load).err();
            }
            refs.catch_up(chain.ledger(), &by_id).map_err(store_err)?;
            Ok::<(), NodeError>(())
        });
        REPLAYING.with(|r| r.set(false));
        let opened = match (opened, refused) {
            // After a checkpoint the refusal may come from the restored state: nothing is cut,
            // the caller replays everything instead.
            (Err(e), Some(_)) if restored.is_some() => return Err(NodeError::Checkpoint(format!("replay after it: {e:?}"))),
            (Err(NodeError::Replay { .. }), Some((at, height, id, error))) => {
                let removed = BlockStore::cut(&path, at).map_err(store_err)?;
                replayed -= 1;
                eprintln!(
                    "z0d: replay: block {height} {} fails the rules of this release ({error:?}); dropping it and {} blocks stored after it, resyncing from peers",
                    hex::encode(id),
                    removed.saturating_sub(1)
                );
                BlockStore::open_from(&path, at, |_, _| Ok::<(), NodeError>(()))
            }
            (r, _) => r,
        };
        let (store, truncated_tail) = match opened {
            Err(e) if restored.is_some() => return Err(NodeError::Checkpoint(format!("replay after it: {e:?}"))),
            r => r?,
        };
        if restored.is_some() && leaves_error.is_some() {
            return Err(NodeError::Checkpoint(format!("witness index after it: {}", leaves_error.unwrap_or_default())));
        }
        chain.set_side_depth(params.finality_depth);
        prune_reorg_data(&mut chain, REORG_HORIZON, params.finality_depth);
        let mut mempool_limits = MempoolLimits::for_block_limits(chain.ledger().block_limits());
        let mut stake_limits = StakePoolLimits::for_block_limits(chain.ledger().block_limits());
        if let Some((payment, stake)) = crate::profile::relay_proof_limits(&params) {
            (mempool_limits.max_proof_bytes, stake_limits.max_proof_bytes) = (payment, stake);
        }
        let reader = store.reader();
        let statements = Arc::new(crate::statements::StatementsIndex::open(dir).map_err(|e| NodeError::Store(e.into()))?);
        let prune_depth = Some(crate::prune::default_depth(params.emission().block_target_seconds));
        let epoch_suites: Vec<(u16, Arc<dyn PaymentProofVerifier>)> = suites.iter().map(|s| (s.suite, s.verifier.clone())).collect();
        let epoch_rules = crate::epochs::rules_for(&params, dir, &epoch_suites, &epoch_stake).map_err(NodeError::Params)?;
        let final_depth = if params.is_dev() { crate::epochs::DEV_FINAL_DEPTH } else { crate::epochs::FINAL_DEPTH };
        let epochs = Arc::new(crate::epochs::EpochRoots::new(epoch_rules, chain.ledger().params().clone(), final_depth, Some(dir)));
        let mut node = Self {
            params,
            chain,
            following: None,
            refetch: None,
            reorgs: ReorgStats::default(),
            store,
            last_time,
            poisoned: false,
            blocks: by_id,
            refs,
            binding,
            checkpointed: 0,
            checkpoint_every: CHECKPOINT_EVERY,
            checkpoint_due: None,
            checkpoints_taken: 0,
            checkpoint_writer: Arc::default(),
            dir: dir.to_path_buf(),
            reader,
            verifier,
            suites,
            suite_verifiers,
            recent_headers,
            stake_suites,
            mempool: Mempool::new(mempool_limits),
            stake_pool: StakePool::new(stake_limits),
            vote_pool: VotePool::default(),
            leaves,
            leaves_error,
            relay_pool: HashMap::new(),
            claim_requests: std::collections::BTreeSet::new(),
            feeds: HashMap::new(),
            block_refusals: Vec::new(),
            watch: crate::conflict::ConflictWatch::open(dir),
            root_worker: None,
            root_check,
            folded_back: vec![],
            template_cache: Mutex::new(None),
            template_txs: Mutex::default(),
            stale_relays: Default::default(),
            prune_depth,
            prune_past_checkpoint: false,
            whole_from: 0,
            statements,
            epochs,
        };
        node.update_leaves();
        node.checkpointed = node.height();
        if replayed > 0 {
            if let Err(e) = node.checkpoint() {
                eprintln!("z0d: checkpoint not written: {e}");
            }
        }
        Ok((node, OpenReport { replayed, truncated_tail, checkpoint: restored }))
    }

    pub fn params(&self) -> &NetworkParams {
        &self.params
    }

    pub fn chain(&self) -> &Chain {
        &self.chain
    }

    /// Blocks between two checkpoints (default [`CHECKPOINT_EVERY`]).
    pub fn set_checkpoint_every(&mut self, blocks: u64) {
        self.checkpoint_every = blocks.max(1);
    }

    pub fn height(&self) -> u64 {
        self.chain.ledger().tip_height()
    }

    /// The miner's capability bytes for `payout`: a z0 address (`z0dev1...`, `z0t1...`, `z0...`,
    /// decoded with the wallet's codec and checked for this chain), a hex
    /// `RecipientCapability`, or on dev networks any other label (mapped to a deterministic,
    /// NOT private, dev capability). Text with an address prefix is never treated as a label:
    /// a mistyped address is refused instead of paying a label.
    pub fn payout_capability(&self, payout: &str) -> Result<Vec<u8>, NodeError> {
        let chain_id = self.params.chain().chain_id;
        // A reward note has the version of the capability it pays, and the chain creates notes
        // of one version only.
        let version = self.params.note_version();
        let for_this_chain = |b: Vec<u8>| match z0_relation::RecipientCapability::from_bytes(&b, chain_id) {
            Ok(c) if c.version() == version => Ok(b),
            Ok(c) => Err(NodeError::Params(format!("payout is a version {} capability; this network pays version {version} capabilities", c.version()))),
            Err(e) => Err(NodeError::Params(format!("payout capability: {e:?}"))),
        };
        if is_address_text(payout) {
            return for_this_chain(z0_address::decode(payout, chain_id).map_err(|e| NodeError::Params(format!("payout address: {e}")))?);
        }
        if let Ok(b) = hex::decode(payout) {
            if z0_relation::RecipientCapability::from_bytes(&b, chain_id).is_ok() {
                return for_this_chain(b);
            }
        }
        if self.params.is_dev() {
            return Ok(crate::params::dev_capability_for(chain_id, payout, version));
        }
        Err(NodeError::Params("payout must be a hex recipient capability for this network".into()))
    }

    /// Template for `family` on the current tip: the miner and development shares to `payout` and the
    /// development fund (60/10, 60/0 from year 3; staking is issued only when earned), of the subsidy clipped
    /// to the capacity left under the issuance cap. Zero shares get no note.
    /// Admitted payments that are still valid on the tip are included (fee descending).
    pub fn template(&self, family: ProofFamily, payout: &str, now: u64) -> Result<TemplateInfo, NodeError> {
        self.template_anchored(family, payout, &[], now)
    }

    /// As `template`, with parent anchoring: the template relays the admitted headers of every
    /// anchor chain that extend the tip's relay view (lazy relay), and binds `declared`, the
    /// anchors the pool's seal will carry ((kind 0 parent / 1 co-child, registry id)).
    pub fn template_anchored(&self, family: ProofFamily, payout: &str, declared: &[(u8, u8)], now: u64) -> Result<TemplateInfo, NodeError> {
        self.template_payouts(family, payout, &[], &[], declared, now)
    }

    /// Ask this node's templates to claim the reward account of `to` (a registered address).
    /// Returns what a claim in the next block would pay; 0: the account has credits, none
    /// mature yet. The request stays until the account is empty. Anyone may ask: the note goes
    /// to the account's own address.
    pub fn request_claim(&mut self, to: &str) -> Result<u64, NodeError> {
        let ledger = self.chain.ledger();
        if ledger.reward_account_params().is_none() {
            return Err(NodeError::Params("this network has no reward accounts".into()));
        }
        let handle = self.registered_handle(to)?;
        if ledger.reward_credits(&handle).is_empty() {
            return Err(NodeError::Params("this reward account is empty".into()));
        }
        let claimable = ledger.claimable_reward(&handle);
        // Requests for accounts that were emptied since are done.
        let done: Vec<_> = self.claim_requests.iter().filter(|h| ledger.reward_credits(h).is_empty()).copied().collect();
        for h in done {
            self.claim_requests.remove(&h);
        }
        if self.claim_requests.len() >= MAX_CLAIM_REQUESTS && !self.claim_requests.contains(&handle) {
            return Err(NodeError::Params("too many claim requests are waiting".into()));
        }
        self.claim_requests.insert(handle);
        Ok(claimable)
    }

    /// The handle of a registered address (as `registered_payout`).
    pub fn registered_handle(&self, to: &str) -> Result<z0_relation::RegistryHandle, NodeError> {
        let capability = self.registered_payout(to)?;
        Ok(z0_address::short::ShortAddress::of_capability(&self.params.chain().chain_id, &capability).handle)
    }

    /// The claims of the next template: up to `MAX_BLOCK_CLAIMS` requested accounts with mature
    /// credits, as (reward outputs, openings).
    fn template_claims(&self, seed: &[u8]) -> (Vec<z0_relation::Digest64>, Vec<Vec<u8>>) {
        let ledger = self.chain.ledger();
        self.claim_requests
            .iter()
            .filter_map(|handle| ledger.claim_for_template(handle, seed))
            .take(z0_ledger::accounts::MAX_BLOCK_CLAIMS)
            .unzip()
    }

    /// The capability of a registered address: a short address, or a long address or hex
    /// capability that has one. A block with several miner notes names each by its handle. A
    /// tagged short address is refused: a reward note has no subaddress tag.
    fn registered_payout(&self, to: &str) -> Result<Vec<u8>, NodeError> {
        self.payout_registration(to)?.ok_or_else(|| NodeError::Params(unregistered_reason(to)))
    }

    /// As `registered_payout`, `None` for a well formed address that is not registered.
    fn payout_registration(&self, to: &str) -> Result<Option<Vec<u8>>, NodeError> {
        let chain_id = self.params.chain().chain_id;
        let ledger = self.chain.ledger();
        if z0_address::short::is_short_address(to) {
            let short = z0_address::short::ShortAddress::decode(to, &chain_id).map_err(|e| NodeError::Params(format!("payout address: {e}")))?;
            if short.tag.is_some() {
                return Err(NodeError::Params("a payout address must not carry a subaddress tag".into()));
            }
            return Ok(ledger.registered(&short.handle).map(|e| e.capability.clone()));
        }
        let capability = self.payout_capability(to)?;
        let handle = z0_address::short::ShortAddress::of_capability(&chain_id, &capability).handle;
        Ok(ledger.registered(&handle).filter(|e| e.capability == capability).map(|_| capability))
    }

    /// The registered entries of `list`, and the others as skipped.
    fn split_registered(&self, list: &[(String, u64)], credit: bool, skipped: &mut Vec<SkippedPayout>) -> Result<Vec<(Vec<u8>, u64)>, NodeError> {
        let mut out = Vec::new();
        for (to, atoms) in list {
            match self.payout_registration(to)? {
                Some(c) => out.push((c, *atoms)),
                None => skipped.push(SkippedPayout { to: to.clone(), atoms: *atoms, credit, reason: unregistered_reason(to) }),
            }
        }
        Ok(out)
    }

    /// As `template_anchored`, with the miner amount (share plus fees) split by the caller:
    /// each `(address, atoms)` of `payouts` gets a miner note of exactly that amount and
    /// `payout` gets the rest, which must be 0 or at least
    /// `z0_ledger::issuance::MIN_MINER_OUTPUT_ATOMS`. With payouts, every address and `payout`
    /// itself must be registered. A pool pays its miners this way in the block it finds.
    ///
    /// An entry whose address is not registered is left out (`TemplateInfo::skipped`) and its
    /// atoms go to `payout`, so a pool that pays long addresses needs no registration step.
    /// When `payout` itself is a long address that is not registered, the block pays it the
    /// whole amount, which registers it for free, and skips every entry.
    pub fn template_payouts(
        &self,
        family: ProofFamily,
        payout: &str,
        payouts: &[(String, u64)],
        credits: &[(String, u64)],
        declared: &[(u8, u8)],
        now: u64,
    ) -> Result<TemplateInfo, NodeError> {
        let (mut t, selection) = self.template_rewards(family, payout, payouts, credits, declared, now)?;
        t.body.payments = selection.payments.iter().map(|t| (**t).clone()).collect();
        t.stake = selection.stake.clone();
        Ok(t)
    }

    /// As `template_payouts`, with the transactions apart: the body of the template holds the
    /// rewards only, and templates made while the tip and the pools are unchanged share one
    /// `TemplateTxs`. `template_txs` finds it again by its id.
    pub fn template_split(
        &self,
        family: ProofFamily,
        payout: &str,
        payouts: &[(String, u64)],
        credits: &[(String, u64)],
        declared: &[(u8, u8)],
        now: u64,
    ) -> Result<(TemplateInfo, TemplateTxs), NodeError> {
        let (mut t, selection) = self.template_rewards(family, payout, payouts, credits, declared, now)?;
        t.body.payments.clear();
        t.body.aggregate = None;
        let mut kept = self.template_txs.lock().unwrap_or_else(|e| e.into_inner());
        if !kept.iter().any(|s| s.id == selection.id && s.key.tip == selection.key.tip) {
            let parent = self.chain.header_link(&selection.key.tip).map(|(parent, _)| parent);
            kept.retain(|s| s.key.tip == selection.key.tip || Some(s.key.tip) == parent);
            if kept.len() == KEPT_TEMPLATE_TXS {
                kept.pop_front();
            }
            kept.push_back(selection.clone());
        }
        Ok((t, TemplateTxs(selection)))
    }

    /// The transactions of a split template of the current tip or its parent.
    pub fn template_txs(&self, id: &Digest64) -> Option<TemplateTxs> {
        let kept = self.template_txs.lock().unwrap_or_else(|e| e.into_inner());
        kept.iter().find(|s| s.id == *id).cloned().map(TemplateTxs)
    }

    /// A template whose body holds the rewards and an outline of its transactions.
    fn template_rewards(
        &self,
        family: ProofFamily,
        payout: &str,
        payouts: &[(String, u64)],
        credits: &[(String, u64)],
        declared: &[(u8, u8)],
        now: u64,
    ) -> Result<(TemplateInfo, Arc<TemplateSelection>), NodeError> {
        let height = self.height() + 1;
        let tip = self.chain.ledger().tip_id();
        // Epoch staking model: the open staking budgets are reserved before the subsidy is clipped.
        let budget = self.chain.ledger().next_block_budget().map_err(NodeError::Params)?;
        if !credits.is_empty() && self.chain.ledger().reward_account_params().is_none() {
            return Err(NodeError::Params("this network has no reward accounts".into()));
        }
        let mut skipped = Vec::new();
        let (miner, split, credited) = match self.payout_registration(payout)? {
            Some(miner) => {
                let split = self.split_registered(payouts, false, &mut skipped)?;
                let credited = self.split_registered(credits, true, &mut skipped)?;
                let handle = |(c, atoms): (Vec<u8>, u64)| (z0_address::short::ShortAddress::of_capability(&self.params.chain().chain_id, &c).handle, atoms);
                (miner, split, credited.into_iter().map(handle).collect())
            }
            None if z0_address::short::is_short_address(payout) => return Err(NodeError::Params(unregistered_reason(payout))),
            None => {
                let reason = "the pool address is not registered yet, this block registers it";
                let all = payouts.iter().map(|p| (p, false)).chain(credits.iter().map(|p| (p, true)));
                skipped.extend(all.map(|((to, atoms), credit)| SkippedPayout { to: to.clone(), atoms: *atoms, credit, reason: reason.into() }));
                (self.payout_capability(payout)?, vec![], vec![])
            }
        };
        // Fees go to the miner: pick the transactions first, then pay share + their fees.
        let selection = self.template_selection(height, &tip);
        let (reward_outputs, reward_openings) = issuance(&self.params)?
            .rewards_for_budget_with_payouts(height, &budget, selection.fees, &miner, &split, &credited, &tip)
            .map_err(NodeError::Params)?;
        // A note version 3 chain carries compact openings: fixed recipients implied, the miner
        // by handle when its address is registered (about 0.3 KB per block instead of 7.5 KB).
        let mut rewards = (reward_outputs, self.chain.ledger().compact_reward_openings(reward_openings));
        // Claims of requested reward accounts come last.
        if self.chain.ledger().reward_account_params().is_some() {
            let (outputs, openings) = self.template_claims(&tip);
            rewards.0.extend(outputs);
            rewards.1.extend(openings);
        }
        let mut t = self.template_parts(family, rewards, &selection, declared, now)?;
        t.skipped = skipped;
        Ok((t, selection))
    }

    /// The transactions of the next block with their digests and fees: the last selection
    /// while the tip and the pools are as they were, else a fresh one. A selection made before
    /// the root of its payments was ready is made again once aggregation applies.
    fn template_selection(&self, height: u64, tip: &BlockId) -> Arc<TemplateSelection> {
        let key = TemplateKey { tip: *tip, height, mempool: self.mempool.revision(), stake: self.stake_pool.revision(), votes: self.vote_pool.revision() };
        let folds = self.root_worker.is_some() && self.chain.ledger().aggregation_rules().is_some_and(|r| r.active_at(height));
        let mut cache = self.template_cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = cache.as_ref().filter(|s| s.key == key && (s.aggregate.is_some() || !folds)) {
            return s.clone();
        }
        let (payments, stake, aggregate) = self.select_for_block(height);
        let fees = self.chain.ledger().miner_fees(&payments, &stake);
        let payment_digests = self.mempool.digests_for(&payments);
        let stake_digests = self.stake_pool.digests_for(&stake);
        let payments = self.shared_payments(payments, &payment_digests);
        let mut s = TemplateSelection { key, id: [0; 64], payments, stake, aggregate, payment_digests, stake_digests, fees };
        s.id = body_root_from_digests(&s.outline(Default::default()), &s.stake, &s.payment_digests, &s.stake_digests, None).expect("a digest pair per transaction");
        let s = Arc::new(s);
        *cache = Some(s.clone());
        s
    }

    /// `payments`, each as the kept selections hold it where one of them does.
    fn shared_payments(&self, payments: Vec<z0_ledger::PaymentTx>, digests: &[TxDigests]) -> Vec<Arc<z0_ledger::PaymentTx>> {
        let kept = self.template_txs.lock().unwrap_or_else(|e| e.into_inner());
        let held: HashMap<(&Digest64, &Digest64), &Arc<z0_ledger::PaymentTx>> =
            kept.iter().flat_map(|s| s.payment_digests.iter().zip(&s.payments)).map(|(d, t)| ((&d.statement, &d.proof), t)).collect();
        let same = |t: z0_ledger::PaymentTx, d: &TxDigests| match held.get(&(&d.statement, &d.proof)) {
            Some(h) if (h.reference_height, h.proof_suite) == (t.reference_height, t.proof_suite) => (*h).clone(),
            _ => Arc::new(t),
        };
        payments.into_iter().zip(digests).map(|(t, d)| same(t, d)).collect()
    }

    /// Parent anchoring: admit headers of anchor chain `chain` from this node's header feed
    /// (`submitparentheaders`). Each is checked against its own chain's rules (known parent,
    /// exact bits, work, median time) before it is offered to templates. A header may come as
    /// the chain's node serialises it; it is pooled in the relay encoding. Returns
    /// (accepted, refusals).
    pub fn submit_parent_headers(&mut self, chain: u8, headers: Vec<Vec<u8>>) -> (usize, Vec<String>) {
        const MAX_POOLED: usize = 4096;
        let mut accepted = 0;
        let mut refused = Vec::new();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        for raw in headers {
            match self.chain.admit_relay(chain, &raw) {
                Ok(raw) => {
                    let format = self.chain.anchoring().and_then(|p| p.chain(chain)).map(|c| c.format);
                    let hash = format.and_then(|f| z0_mining::relay::parse_header(f, &raw).ok()).map(|h| h.hash);
                    let height = hash.and_then(|h| self.chain.relay_node(chain, &h)).map(|n| n.height);
                    let feed = self.feeds.entry(chain).or_default();
                    feed.last_accepted = Some(now);
                    feed.best_height = feed.best_height.max(height);
                    let pool = self.relay_pool.entry(chain).or_default();
                    if !pool.contains(&raw) {
                        if pool.len() >= MAX_POOLED {
                            pool.remove(0);
                        }
                        pool.push(raw);
                    }
                    accepted += 1;
                }
                Err(e) => {
                    let reason = format!("{e:?}");
                    self.feeds.entry(chain).or_default().last_refused = Some(Refused { time: now, reason: reason.clone() });
                    refused.push(reason);
                }
            }
        }
        (accepted, refused)
    }

    /// What the header feed of anchor chain `chain` last did.
    pub fn feed_state(&self, chain: u8) -> FeedState {
        self.feeds.get(&chain).cloned().unwrap_or_default()
    }

    /// The last block of family index `family` this node refused.
    pub fn block_refusal(&self, family: usize) -> Option<&Refused> {
        self.block_refusals.get(family)?.as_ref()
    }

    /// A block write failed; every later block is refused until restart.
    /// The conflicting finality alarm, once raised.
    pub fn finality_conflict(&self) -> Option<&crate::conflict::Conflict> {
        self.watch.alarm()
    }

    pub fn finality_conflict_json(&self) -> serde_json::Value {
        self.watch.json()
    }

    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// How far the relayed tip of anchor chain `chain` on the current tip is behind at local
    /// time `now`: (seconds since its time, blocks below the best header the feed delivered).
    pub fn relay_lag(&self, chain: u8, now: u64) -> (Option<u64>, Option<u64>) {
        let tip = self.chain.ledger().tip_id();
        let Some((_, node)) = self.chain.relay_tip(&tip, chain) else { return (None, None) };
        let blocks = self.feeds.get(&chain).and_then(|f| f.best_height).map(|best| best.saturating_sub(node.height));
        (Some(now.saturating_sub(node.time)), blocks)
    }

    /// Log once when the relayed tip of a co-child chain (Dogecoin) gets older than its
    /// `max_tip_age`, and once when it is fresh again.
    pub fn note_relay_ages(&mut self, now: u64) {
        let next = self.height() + 1;
        let registry = self.chain.tip_registry();
        let Some(p) = registry.anchoring.as_deref() else { return };
        let mut lines = vec![];
        for c in p.chains.iter().filter(|c| c.positions.cochild.is_some() && c.active_at(next)) {
            let age = self.relay_lag(c.id, now).0;
            let stale = age.is_none_or(|a| a > c.max_tip_age);
            if stale && !self.stale_relays.contains(&c.id) {
                let age = age.map_or_else(|| "not started".to_string(), |a| format!("{a} s old"));
                lines.push((c.id, true, format!(
                    "z0d: {} relay is {age} (max_tip_age {} s); co-child seals are refused until the header feed delivers, pools mine z0 under the parent alone",
                    c.ticker, c.max_tip_age
                )));
            } else if !stale && self.stale_relays.contains(&c.id) {
                lines.push((c.id, false, format!("z0d: {} relay is fresh again", c.ticker)));
            }
        }
        drop(registry);
        for (id, stale, line) in lines {
            eprintln!("{line}");
            if stale {
                self.stale_relays.insert(id);
            } else {
                self.stale_relays.remove(&id);
            }
        }
    }

    /// Whether a co-child anchor (Dogecoin) can pass the freshness rule in template `t` right
    /// now, and why not. `None` when no co-child chain applies to the template's family.
    pub fn cochild_readiness(&self, t: &TemplateInfo) -> Option<(bool, Option<String>)> {
        let registry = self.chain.tip_registry();
        let p = registry.anchoring.as_deref()?;
        let c = p.chains.iter().find(|c| c.positions.cochild.is_some() && c.families.contains(&t.family))?;
        if !c.active_at(t.height) {
            return Some((false, Some(format!("{} is not active at height {}", c.ticker, t.height))));
        }
        let tip = self.chain.ledger().tip_id();
        let relayed = self.chain.relay_tip(&tip, c.id).filter(|(h, _)| *h != c.checkpoint.hash).map(|(_, n)| n.time);
        // Headers this template relays count: the seal anchors on the branch after them.
        let carried = t
            .relay
            .iter()
            .filter(|b| b.chain == c.id)
            .flat_map(|b| &b.headers)
            .filter_map(|raw| z0_mining::relay::parse_header(c.format, raw).ok())
            .map(|h| self.chain.relay_node(c.id, &h.hash).map_or(h.time, |n| n.time))
            .max();
        let Some(time) = relayed.max(carried) else {
            return Some((false, Some(format!("no {} header relayed yet; start the header feed", c.ticker))));
        };
        let age = t.header.time.saturating_sub(time);
        if age > c.max_tip_age {
            return Some((false, Some(format!("{} relayed tip is {age} s older than the block (max_tip_age {} s)", c.ticker, c.max_tip_age))));
        }
        Some((true, None))
    }

    /// Pooled (admitted, not yet relayed on the tip) headers of anchor chain `chain`.
    pub fn pooled_relay_headers(&self, chain: u8) -> usize {
        self.relay_pool.get(&chain).map_or(0, Vec::len)
    }

    /// Drop pooled relay headers the tip's branch already relayed or can no longer relay
    /// (below the relay window).
    fn prune_relay_pool(&mut self) {
        let tip = self.chain.ledger().tip_id();
        let chain = &self.chain;
        for (id, pool) in self.relay_pool.iter_mut() {
            pool.retain(|raw| chain.relay_pending(&tip, *id, raw));
        }
    }

    /// Relay batches for a template on the current tip with header time `time` (anchoring only).
    fn relay_batches(&self, time: u64) -> Vec<RelayBatch> {
        let Some(params) = self.chain.anchoring() else { return vec![] };
        let tip = self.chain.ledger().tip_id();
        let height = self.height() + 1;
        params
            .chains
            .iter()
            .filter(|c| c.active_at(height) && c.unimplemented().is_none())
            .filter_map(|c| {
                let pool = self.relay_pool.get(&c.id)?;
                let headers = self.chain.plan_relay(&tip, c.id, pool, time);
                (!headers.is_empty()).then_some(RelayBatch { chain: c.id, headers })
            })
            .collect()
    }

    /// Set the root prover templates fold payments with while aggregation is active. Roots are
    /// proved on the prover's own thread, never under the node lock.
    pub fn set_root_prover(&mut self, prover: Option<Arc<dyn crate::aggregation::RootProver>>) {
        self.root_worker = prover.map(crate::aggregation::RootWorker::new);
    }

    /// After a reorganization: the payments this node folded whose inputs are unspent again
    /// and not pooled, for `return_folded`. Payments that came folded from other producers
    /// have no proofs here; their wallets resubmit them.
    fn take_folded_back(&mut self) {
        let Some(worker) = &self.root_worker else { return };
        let (ledger, mempool) = (self.chain.ledger(), &self.mempool);
        let back = worker.folded_back(|tx| {
            z0_relation::PaymentStatement::from_bytes(&tx.statement)
                .is_ok_and(|s| s.input_nullifiers.iter().all(|n| !ledger.is_spent(n) && !mempool.spends(n)))
        });
        self.folded_back.extend(back);
    }

    /// After a reorganization: the payments of the blocks it disconnected (from `old_tip` down
    /// to the fork), oldest first, for `return_folded` to admit again against the new tip.
    /// Folded payments have no proof in the body; `take_folded_back` covers this node's own.
    fn take_disconnected(&mut self, old_tip: &BlockId, fork_height: u64) {
        let mut ids = vec![];
        let mut at = *old_tip;
        while let Some((parent, height)) = self.chain.header_link(&at) {
            if height <= fork_height || ids.len() == RETURNED_BLOCKS {
                break;
            }
            ids.push(at);
            at = parent;
        }
        let size = |tx: &z0_ledger::PaymentTx| tx.statement.len() + tx.proof.len();
        let mut bytes: usize = self.folded_back.iter().map(size).sum();
        for id in ids.iter().rev() {
            let Some((_, r)) = self.blocks.get(id) else { continue };
            let Some((body, _)) = self.read(&r).and_then(|b| decode_block_body(&b.body)) else { continue };
            for tx in body.payments {
                if !tx.proof.is_empty() && !self.mempool.contains(&crate::mempool::payment_id(&tx)) && !self.folded_back.contains(&tx) {
                    if bytes + size(&tx) > RETURNED_BYTES {
                        return;
                    }
                    bytes += size(&tx);
                    self.folded_back.push(tx);
                }
            }
        }
    }

    /// Whether a root for a template is being proved.
    pub fn root_proof_pending(&self) -> bool {
        self.root_worker.as_ref().is_some_and(|w| w.busy())
    }

    /// Mempool payments and stake transactions for the next block (fee descending).
    fn select_txs(&self) -> (Vec<z0_ledger::PaymentTx>, Vec<z0_ledger::stake::StakeTx>) {
        let payments = self.mempool.select(self.chain.ledger());
        let stake = self.stake_pool.select_with(self.chain.ledger(), &nullifiers_of(&payments), self.vote_pool.batches());
        fit_block_bytes(self.chain.ledger().block_limits(), payments, stake)
    }

    /// The transactions of the block at `height`: folded under one root when the rules are
    /// active and the root of the selection is ready, else plain.
    fn select_for_block(&self, height: u64) -> (Vec<z0_ledger::PaymentTx>, Vec<z0_ledger::stake::StakeTx>, Option<z0_ledger::aggregate::AggregateSection>) {
        if let Some(folded) = self.select_folded(height) {
            return folded;
        }
        let (payments, stake) = self.select_txs();
        (payments, stake, None)
    }

    fn select_folded(&self, height: u64) -> Option<(Vec<z0_ledger::PaymentTx>, Vec<z0_ledger::stake::StakeTx>, Option<z0_ledger::aggregate::AggregateSection>)> {
        let worker = self.root_worker.as_ref()?;
        let ledger = self.chain.ledger();
        let rules = ledger.aggregation_rules().filter(|r| r.active_at(height))?;
        // Covered payments are selected without their proofs: folding frees that space.
        let candidates = self.mempool.select_counting(ledger, |tx| rules.leaf_key(tx.proof_suite).is_some());
        let plan = crate::aggregation::plan(ledger, height, &candidates)?;
        let root_proof = worker.root(&ledger.tip_id(), &plan)?;
        let (payments, section) = plan.apply(root_proof);
        let stake = self.stake_pool.select_with(ledger, &nullifiers_of(&payments), self.vote_pool.batches());
        // Fitted again with the real section; the root covers exactly its payments, so if one
        // of them no longer fits the block is mined plain.
        let (payments, stake) = fit_block_bytes_with(ledger.block_limits(), payments, stake, Some(&section));
        let kept = payments.iter().filter(|p| z0_ledger::aggregate::is_aggregated(p.proof_suite)).count();
        (kept == section.count as usize).then_some((payments, stake, Some(section)))
    }

    /// TEST HOOK (feature `test-hooks`): a template with the given reward outputs and
    /// openings instead of the issuance rule's (only valid under a matching test reward policy).
    #[cfg(feature = "test-hooks")]
    pub fn template_with_rewards(
        &self,
        family: ProofFamily,
        reward_outputs: Vec<z0_relation::Digest64>,
        reward_openings: Vec<Vec<u8>>,
        now: u64,
    ) -> Result<TemplateInfo, NodeError> {
        self.template_with(family, (reward_outputs, reward_openings), now)
    }

    #[cfg(feature = "test-hooks")]
    fn template_with(
        &self,
        family: ProofFamily,
        (reward_outputs, reward_openings): (Vec<z0_relation::Digest64>, Vec<Vec<u8>>),
        now: u64,
    ) -> Result<TemplateInfo, NodeError> {
        let selection = self.template_selection(self.height() + 1, &self.chain.ledger().tip_id());
        let mut t = self.template_parts(family, (reward_outputs, reward_openings), &selection, &[], now)?;
        t.body.payments = selection.payments.iter().map(|t| (**t).clone()).collect();
        t.stake = selection.stake.clone();
        Ok(t)
    }

    fn template_parts(
        &self,
        family: ProofFamily,
        rewards: (Vec<z0_relation::Digest64>, Vec<Vec<u8>>),
        selection: &TemplateSelection,
        declared: &[(u8, u8)],
        now: u64,
    ) -> Result<TemplateInfo, NodeError> {
        if self.watch.alarm().is_some() {
            return Err(NodeError::FinalityConflict);
        }
        let index = self.chain.family_index(family).ok_or(NodeError::Rejected(ChainError::BadFamily))?;
        let height = self.height() + 1;
        let tip = self.chain.ledger().tip_id();
        let mut body = selection.outline(rewards);
        // The local clock, or the earliest time the median and the family spacing allow.
        let time = now.max(self.last_time + 1).max(self.chain.min_time(&tip, index).map_err(NodeError::Rejected)?);
        // The family spacing can push the earliest time past the future limit, and such a block
        // is deferred, here and at peers.
        let work = self.chain.work_params();
        if work.family_min_spacing > 0 && time > now.saturating_add(work.future_limit) {
            return Err(NodeError::FamilyResting { until: time - work.future_limit });
        }
        let relay = self.relay_batches(time);
        let header = self
            .chain
            .template_from_digests(&tip, index, &body, &selection.stake, &selection.payment_digests, &selection.stake_digests, &relay, declared, time)
            .map_err(NodeError::Rejected)?;
        body.header_commitment = header.commitment();
        let commitment = header.aux_hash();
        let target_be = header.target_value().to_be_bytes().expect("target < 2^256");
        Ok(TemplateInfo { family, height, header, body, stake: vec![], commitment, target_be, relay, declared: declared.to_vec(), skipped: vec![] })
    }

    /// Validate and store a block. Only accepted blocks are written to disk.
    pub fn submit(&mut self, header: &[u8], seal: &[u8], body: &[u8], now: u64) -> Result<Submitted, NodeError> {
        if self.poisoned {
            return Err(NodeError::Poisoned);
        }
        let (outcome, sync) = self.submit_incoming(Incoming::decode(header, seal, body)?, now)?;
        sync.run().map_err(|e| self.poison(e))?;
        if let Some(due) = self.checkpoint_due.take() {
            if let Err(e) = self.checkpoint_writer.write(due) {
                eprintln!("z0d: checkpoint not written: {e}");
            }
        }
        Ok(outcome)
    }

    /// As `submit`, for a block decoded and hashed outside the lock. The block is appended to
    /// the store but not yet synced: the caller runs the returned sync, after releasing the
    /// lock, before it relays the block or reports it stored. See [`submit_block`].
    pub fn submit_incoming(&mut self, block: Incoming, now: u64) -> Result<(Submitted, PendingSync), NodeError> {
        if self.poisoned {
            return Err(NodeError::Poisoned);
        }
        if self.watch.alarm().is_some() {
            return Err(NodeError::FinalityConflict);
        }
        if self.conflicts_with_checkpoints(&block.header, &block.id) {
            return Err(NodeError::OffCheckpoint);
        }
        let Incoming { header: h, seal: s, body: b, stake, digest, record, .. } = block;
        let votes: Vec<StakeTx> = stake.iter().filter(|t| t.kind == z0_ledger::StakeKind::VoteBatch).cloned().collect();
        let old_tip = self.chain.ledger().tip_id();
        let statements = crate::stripped::encode(&b, &stake, &digest);
        let submitted = self.chain.submit_block_digested(&h, &s, b, stake, digest, now);
        if !votes.is_empty() && self.chain.ledger().finality_params().is_some() {
            self.watch.watch_votes(self.chain.ledger(), &votes);
        }
        let (id, outcome) = match submitted {
            Ok(v) => v,
            Err(e) => {
                if self.chain.ledger().is_stranded() {
                    self.poisoned = true;
                }
                if matches!(e, ChainError::Ledger(LedgerError::BelowReorgHorizon)) {
                    self.reorgs.beyond_horizon += 1;
                }
                // A block waiting for its time or its parent is not a refusal.
                if !matches!(e, ChainError::Deferred | ChainError::UnknownParent) {
                    let family = h.family as usize;
                    if family < self.chain.work_params().families.len() {
                        self.block_refusals.resize(self.chain.work_params().families.len(), None);
                        self.block_refusals[family] = Some(Refused { time: now, reason: format!("{e:?}") });
                    }
                }
                return Err(NodeError::Rejected(e));
            }
        };
        // A detached block is known by header only: nothing to store until its branch wins.
        let sync = if self.chain.is_detached(&id) {
            self.store.pending_sync()
        } else {
            let (at, sync) = self.store.append_unsynced(&record).map_err(|e| {
                self.poisoned = true;
                NodeError::Store(e)
            })?;
            self.last_time = self.last_time.max(h.time);
            self.blocks.insert(id, h.height, at);
            self.recent_headers.insert(h.commitment());
            if let Err(e) = self.statements.put(at.offset, &id, &h.to_bytes(), &statements) {
                eprintln!("z0d: statements index write failed: {e}");
            }
            sync
        };
        drop(record);
        self.note_outcome(&outcome, &old_tip);
        if self.chain.beats_tip(&id) && !self.chain.missing_bodies(&id).is_empty() {
            self.following = Some(id);
        }
        self.follow(now, &id);
        if self.chain.ledger().finality_params().is_some() {
            self.watch.watch_branch(self.chain.ledger());
        }
        // Under the alarm the node keeps the final checkpoint it has and finalizes nothing more.
        if self.watch.alarm().is_none() {
            apply_finality(&mut self.chain);
        }
        // While a heavier branch is being fetched its bodies are deep side blocks: keep them.
        let side_depth = if self.following.is_some() { None } else { self.params.finality_depth };
        let horizon = self.reorg_horizon();
        prune_reorg_data(&mut self.chain, horizon, side_depth);
        // Drop mined, expired and re-organized-away payments.
        self.mempool.prune(self.chain.ledger());
        self.stake_pool.prune(self.chain.ledger());
        self.vote_pool.prune(self.chain.ledger());
        self.update_leaves();
        if let Err(e) = self.refs.catch_up(self.chain.ledger(), &self.blocks) {
            return Err(self.poison(e));
        }
        // On the checkpointed chain a node is catching up: a replay of its blocks is quick, so
        // it takes fewer checkpoints, each of which holds the lock for the state snapshot.
        let every = if assumed_valid(self.height(), &self.chain.ledger().tip_id()) { self.checkpoint_every.saturating_mul(5) } else { self.checkpoint_every };
        if self.height() / every > self.checkpointed / every {
            match self.take_checkpoint() {
                Ok(due) => self.checkpoint_due = Some(due),
                Err(e) => eprintln!("z0d: checkpoint not written: {e}"),
            }
        }
        self.prune_relay_pool();
        Ok((outcome, sync))
    }

    /// Whether the block `id` with header `h` is refused as off the checkpointed chain. A
    /// pruning node on that chain holds, or will hold, its blocks up to the checkpoint in
    /// digest form, and a block in digest form cannot be connected again once a reorganization
    /// has disconnected it. So such a node takes no branch that forks from its chain at or below
    /// the checkpoint height, as if each checkpoint were a rule; a block on its tip is still
    /// taken. An archive node that never pruned, or a node of another chain, takes any branch.
    fn conflicts_with_checkpoints(&self, h: &ChildHeader, id: &BlockId) -> bool {
        let ledger = self.chain.ledger();
        (self.prune_depth.is_some() || self.whole_from > 0)
            && h.height <= checkpoint_height()
            && h.parent != ledger.tip_id()
            && !assumed_valid(h.height, id)
            && ledger.block_at(1).is_some_and(|first| assumed_valid(1, &first))
    }

    /// Write a checkpoint at stop when blocks came in since the last one, so the next start
    /// replays nothing.
    pub fn checkpoint_at_stop(&mut self) -> Result<bool, String> {
        if self.poisoned || self.height() <= self.checkpointed {
            return Ok(false);
        }
        self.checkpoint().map(|_| true)
    }

    /// Write the checkpoint of the current state (see `checkpoint`): the block store, the
    /// archive and the witness files are synced first.
    pub fn checkpoint(&mut self) -> Result<(), String> {
        let due = self.take_checkpoint()?;
        self.checkpoint_writer.write(due).map_err(|e| e.to_string())
    }

    /// The parts of a checkpoint of the current state, its files synced, to write later.
    fn take_checkpoint(&mut self) -> Result<checkpoint::Due, String> {
        self.checkpointed = self.height();
        if let Some(e) = &self.leaves_error {
            return Err(format!("witness index disabled: {e}"));
        }
        let chain = self.chain.snapshot().ok_or("the ledger archive is off")?;
        self.store.sync().map_err(|e| e.to_string())?;
        self.chain.ledger().sync_archive().map_err(|e| e.to_string())?;
        self.refs.sync().map_err(|e| e.to_string())?;
        self.leaves.sync().map_err(|e| e.to_string())?;
        let parts = NodeParts {
            store_end: self.store.end(),
            last_time: self.last_time,
            refs: self.refs.len(),
            blocks: self.blocks.entries(),
            leaves: self.leaves.parts(),
            chain,
        };
        self.checkpoints_taken += 1;
        Ok(checkpoint::Due { seq: self.checkpoints_taken, dir: self.dir.clone(), binding: self.binding, parts })
    }

    fn poison(&mut self, e: std::io::Error) -> NodeError {
        self.poisoned = true;
        NodeError::Store(StoreError::Io(e))
    }

    fn note_outcome(&mut self, outcome: &Submitted, old_tip: &BlockId) {
        match outcome {
            Submitted::Reorganized => {
                self.take_folded_back();
                let Some(r) = self.chain.last_reorg() else { return };
                self.take_disconnected(old_tip, r.fork_height);
                self.reorgs.count += 1;
                self.reorgs.deepest = self.reorgs.deepest.max(r.depth);
                self.reorgs.last = Some(r);
                if self.params.finality_depth.is_some_and(|d| r.depth > d) {
                    self.reorgs.deep_count += 1;
                    eprintln!("z0d: deep reorganization: {} blocks disconnected above height {}", r.depth, r.fork_height);
                }
            }
            Submitted::ReorgRejected(LedgerError::BelowReorgHorizon) => self.reorgs.beyond_horizon += 1,
            _ => {}
        }
    }

    /// Give the ledger the bodies of the branch being followed: from the block store where
    /// this node has them, otherwise peers are asked (`take_refetch`), unless `just`, the
    /// block that came in, is the one before the first missing body: then they are arriving
    /// in order. Once the branch is held in full the fork choice runs on it.
    fn follow(&mut self, now: u64, just: &BlockId) {
        let Some(target) = self.following else { return };
        if !self.chain.beats_tip(&target) {
            self.following = None;
            return;
        }
        let missing = self.chain.missing_bodies(&target);
        self.chain.want(&missing);
        for id in &missing {
            let Some((_, at)) = self.blocks.get(id) else {
                self.refetch = self.chain.header_link(id).map(|(parent, _)| parent).filter(|parent| parent != just);
                return;
            };
            let block = self.read(&at).and_then(|b| {
                let (body, stake) = decode_block_body(&b.body)?;
                Some((ChildHeader::from_bytes(&b.header)?, BlockSeal::from_bytes(&b.seal)?, body, stake))
            });
            let Some((h, s, body, stake)) = block else {
                self.following = None;
                return;
            };
            let old_tip = self.chain.ledger().tip_id();
            match self.chain.submit_block(&h, &s, body, stake, now) {
                Ok((_, outcome)) => self.note_outcome(&outcome, &old_tip),
                Err(ChainError::Ledger(LedgerError::DuplicateBlock)) => {}
                Err(e) => {
                    eprintln!("z0d: stored block of a heavier branch not connected: {e:?}");
                    self.following = None;
                    return;
                }
            }
        }
        self.following = None;
        let old_tip = self.chain.ledger().tip_id();
        let outcome = self.chain.reconsider(&target);
        self.note_outcome(&outcome, &old_tip);
    }

    /// The block after which peers are to be asked for blocks, once: a branch beats the tip
    /// and this node does not have its bodies from there on.
    pub fn take_refetch(&mut self) -> Option<BlockId> {
        self.refetch.take()
    }

    pub fn reorg_stats(&self) -> ReorgStats {
        self.reorgs
    }

    /// `tip - finality_depth`: where a reorganization becomes unusual. A hint for display and
    /// the height the reorg alarm counts from; nothing is final by depth.
    pub fn depth_hint_height(&self) -> Option<u64> {
        self.params.finality_depth.map(|d| self.height().saturating_sub(d))
    }

    fn update_leaves(&mut self) {
        if self.leaves_error.is_none() {
            let (blocks, reader, index) = (&self.blocks, &self.reader, &self.statements);
            let body = |id: &BlockId, r: BlockRef| index.get(r.offset, id).map(|(_, b)| b).or_else(|| reader.read_statements(r).ok().map(|b| b.body));
            let load = |id: &BlockId| blocks.get(id).and_then(|(_, r)| body(id, r)).and_then(|b| decode_block_body(&b));
            if let Err(e) = self.leaves.update(self.chain.ledger(), load) {
                eprintln!("z0d: wallet witness index disabled: {e}");
                self.leaves_error = Some(e);
            }
        }
    }

    /// The best-chain leaf index behind the wallet witness RPCs, or why it is unavailable.
    pub fn leaves(&self) -> Result<&LeafIndex, String> {
        match &self.leaves_error {
            None => Ok(&self.leaves),
            Some(e) => Err(format!("witness index unavailable: {e}")),
        }
    }

    /// Whether this node verifies (and so accepts) private payments.
    pub fn payments_enabled(&self) -> bool {
        self.verifier.is_some() || !self.suites.is_empty()
    }

    /// Whether suite 1 (the `payments` pins) has a verifier.
    pub fn suite1_enabled(&self) -> bool {
        self.verifier.is_some()
    }

    /// Configured payment suites beyond suite 1.
    pub fn payment_suites(&self) -> &[NodeSuite] {
        &self.suites
    }

    /// Configured stake suites beyond suite 1.
    pub fn stake_suites(&self) -> &[crate::stake_suites::NodeStakeSuite] {
        &self.stake_suites
    }

    /// The verifier for a payment of `suite` included in the next block, if any.
    fn suite_verifier_next(&self, suite: u16) -> Option<Arc<dyn PaymentProofVerifier>> {
        self.remembering_next(suite).map(|v| v as Arc<dyn PaymentProofVerifier>)
    }

    fn remembering_next(&self, suite: u16) -> Option<Arc<Remembering>> {
        if suite == z0_ledger::DEFAULT_PROOF_SUITE {
            return self.verifier.clone();
        }
        let next = self.height() + 1;
        let pv = self.chain.ledger().params().protocol_version;
        let i = self.suites.iter().position(|s| s.suite == suite && s.protocol_version == pv && s.active_at(next))?;
        self.suite_verifiers.get(i).cloned()
    }

    /// The proofs of `block` that are not yet known to verify, each with its verifier and the
    /// context the ledger will hand it when it connects the block. Empty when the block is not
    /// on top of the tip (a side branch is validated only if it becomes the best chain). A
    /// transaction the ledger will refuse for another reason is left out or fails; either way
    /// `submit_incoming` decides. Only for a block whose work was checked: a block without
    /// work must not buy verification.
    pub fn block_proofs(&self, block: &Incoming) -> ProofWork {
        let ledger = self.chain.ledger();
        if block.header.parent != ledger.tip_id() {
            return ProofWork::default();
        }
        let mut payments = Vec::new();
        for (index, (tx, d)) in block.body.payments.iter().zip(&block.digest.payments).enumerate() {
            let Ok(statement) = z0_relation::PaymentStatement::from_bytes(&tx.statement) else { continue };
            let (Some(context), Some(verifier)) = (ledger.context_at(statement.anchor, tx.reference_height), self.remembering_next(tx.proof_suite)) else { continue };
            if !verifier.accepted(&TxDigests { statement: d.statement, proof: d.proof }, &context) {
                payments.push((index, verifier, context));
            }
        }
        let stake = if block.stake.is_empty() {
            vec![]
        } else {
            crate::stake_gate::collect(|| ledger.stage_block_stake(&block.stake, &block.digest.stake)).1
        };
        ProofWork { payments, stake, root: self.block_root(block) }
    }

    /// The payment proofs of a block some way above the tip, to verify before its turn comes;
    /// None while one of them refers to a block the chain does not have yet.
    pub fn proofs_ahead(&self, block: &Incoming) -> Option<ProofWork> {
        let ledger = self.chain.ledger();
        let mut payments = Vec::new();
        for (index, (tx, d)) in block.body.payments.iter().zip(&block.digest.payments).enumerate() {
            let statement = z0_relation::PaymentStatement::from_bytes(&tx.statement).ok()?;
            let context = ledger.context_at(statement.anchor, tx.reference_height)?;
            let verifier = self.remembering_next(tx.proof_suite)?;
            if !verifier.accepted(&TxDigests { statement: d.statement, proof: d.proof }, &context) {
                payments.push((index, verifier, context));
            }
        }
        Some(ProofWork { payments, stake: vec![], root: None })
    }

    /// The root of `block` if it has one not yet known to verify, with the statement digest
    /// the ledger will compute for it.
    fn block_root(&self, block: &Incoming) -> Option<(Arc<crate::aggregation::RememberingRoot>, Digest64)> {
        let section = block.body.aggregate.as_ref()?;
        let verifier = self.root_check.clone()?;
        let ledger = self.chain.ledger();
        let rules = ledger.aggregation_rules().filter(|r| r.active_at(block.header.height))?;
        let mut entries = Vec::new();
        for (tx, d) in block.body.payments.iter().zip(&block.digest.payments) {
            let Some(leaf) = z0_ledger::aggregate::leaf_suite(tx.proof_suite) else { continue };
            let statement = z0_relation::PaymentStatement::from_bytes(&tx.statement).ok()?;
            let context = ledger.context_at(statement.anchor, tx.reference_height)?;
            entries.push(z0_ledger::aggregate::Entry { leaf_suite: leaf, leaf_key: *rules.leaf_key(leaf)?, statement: d.statement, context });
        }
        let digest = z0_ledger::aggregate::statement_digest(ledger.params(), section.root_suite, &entries);
        (!verifier.accepted(&digest, section.count, &section.root_proof)).then_some((verifier, digest))
    }

    /// Header, time and proof-of-work checks of `block` (`Chain::check_work`), without its body.
    pub fn check_work(&self, block: &Incoming, now: u64) -> Result<(), ChainError> {
        self.chain.check_work(&block.header, &block.seal, now)
    }

    /// `check_work` and the seal rules that need no body (`Chain::check_seal`): a block that
    /// fails is not passed on.
    pub fn check_seal(&mut self, header: &ChildHeader, seal: &BlockSeal, now: u64) -> Result<(), ChainError> {
        self.chain.check_seal(header, seal, now)
    }

    /// Whether a block with this header commitment was stored recently (the last
    /// `RECENT_HEADERS` blocks; an older block may be reported as unknown).
    pub fn has_header(&self, commitment: &[u8; 64]) -> bool {
        self.recent_headers.set.contains(commitment)
    }

    /// The statement and proof digests of pooled transactions that are byte for byte these
    /// (`None`: not pooled). Lets the peer network announce a block of this node's own
    /// template without hashing its proofs again; call it before `submit` prunes the pools.
    pub fn pooled_digests(&self, payments: &[PaymentTx], stake: &[StakeTx]) -> (Vec<Option<TxDigests>>, Vec<Option<TxDigests>>) {
        let p = payments.iter().map(|tx| self.mempool.iter().find(|(pooled, _)| **pooled == *tx).map(|(_, d)| *d)).collect();
        let s = stake.iter().map(|tx| self.stake_pool.iter().find(|(pooled, _)| **pooled == *tx).map(|(_, d)| *d)).collect();
        (p, s)
    }

    pub fn mempool(&self) -> &Mempool {
        &self.mempool
    }

    /// Set the mempool's minimum relay fee rate in atoms per MiB of statement and proof
    /// (default 0, the wallet's default `zero` fee tier).
    pub fn set_min_relay_fee(&mut self, atoms_per_mib: u64) {
        self.mempool.set_min_fee_per_mib(atoms_per_mib);
    }

    /// Keep an admitted payment out of templates while it is on the Dandelion stem (`true`), or
    /// release it once fluffed. False if it is no longer in the mempool.
    pub fn set_payment_embargo(&mut self, id: &PaymentId, on: bool) -> bool {
        self.mempool.set_embargoed(id, on)
    }

    /// Whether this node verifies (and so accepts) stake transactions.
    pub fn stake_enabled(&self) -> bool {
        self.chain.ledger().stake_enabled()
    }

    /// The suite 1 stake verifier in use: `dev-native` (P1 transports, NOT private) or `none`.
    pub fn stake_verifier_name(&self) -> &'static str {
        if self.stake_enabled() {
            crate::stake_verifier::verifier_name(&self.params)
        } else {
            "none"
        }
    }

    pub fn stake_pool(&self) -> &StakePool {
        &self.stake_pool
    }

    /// Keep a pooled stake transaction out of templates while it is on the Dandelion stem
    /// (`true`), or release it once fluffed. False if it is no longer pooled.
    pub fn set_stake_embargo(&mut self, id: &z0_relation::Digest64, on: bool) -> bool {
        self.stake_pool.set_embargoed(id, on) || self.vote_pool.set_embargoed(id, on)
    }

    /// Admit a stake transaction (full ledger check against the next block, proof included).
    /// This verifies the proof under the caller's lock: z0d admits through the free function
    /// [`submit_stake`], which verifies it outside the lock. Single finality votes (kind 5 with
    /// one entry) go to the vote pool.
    pub fn submit_stake(&mut self, tx: StakeTx) -> Result<(z0_relation::Digest64, z0_ledger::StakeSummary), StakeRefusal> {
        if tx.kind == z0_ledger::StakeKind::VoteBatch {
            return self.vote_pool.admit(self.chain.ledger(), &tx);
        }
        let mempool = &self.mempool;
        self.stake_pool.admit(self.chain.ledger(), tx, |n| mempool.spends(n))
    }

    /// A pooled stake transaction or vote by id.
    pub fn pooled_stake(&self, id: &z0_relation::Digest64) -> Option<StakeTx> {
        self.stake_pool.get(id).cloned().or_else(|| self.vote_pool.get(id))
    }

    /// Whether a stake transaction or vote is pooled.
    pub fn has_stake(&self, id: &z0_relation::Digest64) -> bool {
        self.stake_pool.contains(id) || self.vote_pool.contains(id)
    }

    /// As [`Self::pooled_stake`], without the transactions still on the stem.
    pub fn fluffed_stake(&self, id: &z0_relation::Digest64) -> Option<StakeTx> {
        self.stake_pool.get_fluffed(id).cloned().or_else(|| self.vote_pool.get_fluffed(id))
    }

    pub fn vote_pool(&self) -> &VotePool {
        &self.vote_pool
    }

    /// The pooled vote of key `index` for `link` that is still valid on the tip: (id, weight).
    /// A voter re-submitting a vote it already made gets this instead of a refusal.
    pub fn pooled_vote(&self, link: &z0_ledger::finality::VoteLink, index: u32) -> Option<(z0_relation::Digest64, u64)> {
        let (id, batch) = self.vote_pool.pooled_vote(link, index)?;
        let weight = self.chain.ledger().check_vote(&batch).ok()?;
        Some((id, weight))
    }

    pub fn finalized_height(&self) -> u64 {
        self.chain.ledger().finalized_height()
    }

    /// The epoch roots of this node.
    pub fn epochs(&self) -> Arc<crate::epochs::EpochRoots> {
        self.epochs.clone()
    }

    /// Record what epoch roots attest for every block connected from now on (`--epoch-roots`).
    pub fn record_epochs(&mut self, on: bool) {
        self.chain.record_epochs(on);
    }

    /// The recorded blocks of heights `start..end`, and forget the ones below `start`.
    pub fn take_epoch_blocks(&mut self, start: u64, end: u64) -> Option<Vec<z0_ledger::epoch::EpochBlock>> {
        self.chain.forget_epoch_blocks_below(start);
        self.chain.ledger().epoch_blocks(start, end)
    }

    /// For a block in digest form on top of the tip: `None` if no root is held for its epoch,
    /// otherwise whether the root attests every payment proof it drops, under the contexts the
    /// ledger will verify them against.
    pub fn root_covers(&self, block: &Incoming) -> Option<bool> {
        let claims = self.epochs.claims(block.height(), &block.id())?;
        let ledger = self.chain.ledger();
        if block.header.parent != ledger.tip_id() {
            return Some(false);
        }
        let context = |i: usize| {
            let tx = &block.body.payments[i];
            let statement = z0_relation::PaymentStatement::from_bytes(&tx.statement).ok()?;
            ledger.context_at(statement.anchor, tx.reference_height).map(|c| z0_ledger::encode_context(&c))
        };
        let dropped = crate::epochs::dropped_payments(&block.body.payments, &block.stake, &block.digest, &context);
        Some(dropped.is_some_and(|d| crate::epochs::covered(&d, &claims)))
    }

    /// The newest height a payment in the next block may anchor at: the anchor rule's depth
    /// below the tip, or the final checkpoint if that is higher. A note at or below it can be
    /// spent. This is the consensus anchor rule, not finality.
    pub fn anchor_height(&self) -> u64 {
        self.chain.ledger().branch_final_height(self.height())
    }

    /// Operator tool (RPC `reconsiderblock`): forget the invalid mark of block `id`, or of
    /// every block with `None`, so the block is validated again when a peer offers it. Returns
    /// how many marks were cleared.
    pub fn reconsider(&mut self, id: Option<&z0_relation::Digest64>) -> usize {
        match id {
            Some(id) => usize::from(self.chain.reconsider_block(id)),
            None => self.chain.reconsider_all(),
        }
    }

    /// Admission steps 1-7 against the tip (see `mempool`). Cheap; run under the node lock.
    /// `reference_height` defaults to the tip.
    #[allow(clippy::type_complexity)]
    pub fn payment_precheck(
        &self,
        statement: Vec<u8>,
        proof: Vec<u8>,
        reference_height: Option<u64>,
        proof_suite: u16,
    ) -> Result<(Checked, Arc<dyn PaymentProofVerifier>), PaymentRefusal> {
        if !self.payments_enabled() {
            return Err(PaymentRefusal::Disabled);
        }
        let verifier = self.suite_verifier_next(proof_suite).ok_or(PaymentRefusal::UnknownProofSuite)?;
        let tx = PaymentTx { statement, proof, reference_height: reference_height.unwrap_or_else(|| self.height()), proof_suite };
        Ok((self.mempool.precheck(self.chain.ledger(), tx)?, verifier))
    }

    /// Admission step 8 for a payment whose proof verified against `checked.context`.
    pub fn payment_insert(&mut self, checked: Checked) -> Result<PaymentId, PaymentRefusal> {
        if self.suite_verifier_next(checked.tx.proof_suite).is_none() {
            return Err(PaymentRefusal::Disabled);
        }
        self.mempool.insert(self.chain.ledger(), checked)
    }

    /// Whether the block with this header and body is already stored (or is genesis).
    pub fn knows(&self, header: &[u8], body: &[u8]) -> bool {
        block_id_of(header, body).is_some_and(|id| self.has_block(&id))
    }

    pub fn has_block(&self, id: &BlockId) -> bool {
        self.blocks.contains(id) || *id == self.chain.ledger().genesis_id() || self.chain.ledger().archived_height_of(id).is_some()
    }

    /// Height and stored record of a block: recent ones by id, archived best-chain ones by height.
    fn block_ref(&self, id: &BlockId) -> Option<(u64, BlockRef)> {
        if let Some(x) = self.blocks.get(id) {
            return Some(x);
        }
        let h = self.chain.ledger().archived_height_of(id)?;
        self.refs.get(h).map(|r| (h, r))
    }

    /// Height of a stored block, on any branch.
    pub fn height_of(&self, id: &BlockId) -> Option<u64> {
        self.block_ref(id).map(|(h, _)| h)
    }

    /// Where the best-chain block at `height` is stored.
    fn best_ref(&self, height: u64) -> Option<(BlockId, BlockRef)> {
        let id = self.chain.ledger().block_at(height)?;
        if height < self.refs.len() {
            return self.refs.get(height).map(|r| (id, r));
        }
        self.blocks.get(&id).map(|(_, r)| (id, r))
    }

    /// Height of `id` if it is on the best chain.
    fn best_height(&self, id: &BlockId) -> Option<u64> {
        let h = if *id == self.chain.ledger().genesis_id() { 0 } else { self.block_ref(id)?.0 };
        (self.chain.ledger().block_at(h) == Some(*id)).then_some(h)
    }

    /// Best-chain block ids, dense near the tip and exponentially sparser back to genesis.
    pub fn locator(&self) -> Vec<BlockId> {
        let mut out = Vec::new();
        let (mut h, mut step) = (self.height(), 1u64);
        loop {
            if let Some(id) = self.chain.ledger().block_at(h) {
                out.push(id);
            }
            if h == 0 {
                break;
            }
            if out.len() >= 10 {
                step *= 2;
            }
            h = h.saturating_sub(step);
        }
        out
    }

    /// Where up to `max` best-chain blocks after the first `locator` entry we share (genesis if
    /// none) are stored, stopping before `max_bytes` stored bytes (always at least one block).
    /// The flag is true when the byte bound cut the answer short. Cheap (no block is read):
    /// read them with [`Node::block_reader`] after releasing the node lock.
    pub fn refs_after(&self, locator: &[BlockId], max: usize, max_bytes: usize) -> (Vec<(BlockId, BlockRef)>, bool) {
        let start = locator.iter().find_map(|id| self.best_height(id)).unwrap_or(0);
        self.best_refs(start + 1, max, max_bytes)
    }

    /// Up to `max` best-chain ids after the first `locator` entry on it (genesis if none), and
    /// that entry.
    pub fn ids_after(&self, locator: &[BlockId], max: usize) -> (BlockId, Vec<BlockId>) {
        let ledger = self.chain.ledger();
        let (from, start) = locator.iter().find_map(|id| Some((*id, self.best_height(id)?))).unwrap_or((ledger.genesis_id(), 0));
        (from, (start + 1..=self.height()).take(max).map_while(|h| ledger.block_at(h)).collect())
    }

    /// Where the best-chain blocks `from..` (at most `max`, clipped at the tip; genesis has no
    /// record and is skipped) are stored, bounded by `max_bytes` as [`Node::refs_after`].
    pub fn best_refs(&self, from: u64, max: usize, max_bytes: usize) -> (Vec<(BlockId, BlockRef)>, bool) {
        let mut out = Vec::new();
        let mut bytes = 0u64;
        for h in (from.max(1)..=self.height()).take(max) {
            let Some((id, r)) = self.best_ref(h) else { continue };
            if !out.is_empty() && bytes + r.len > max_bytes as u64 {
                return (out, true);
            }
            bytes += r.len;
            out.push((id, r));
        }
        (out, false)
    }

    /// The lock-free reader of the block store.
    pub fn block_reader(&self) -> Arc<BlockReader> {
        self.reader.clone()
    }

    fn read(&self, r: &BlockRef) -> Option<StoredBlock> {
        match self.reader.read(*r) {
            Ok(b) => Some(b),
            Err(e) => {
                eprintln!("z0d: block store read failed: {e}");
                None
            }
        }
    }

    /// As [`Node::refs_after`], reading the blocks (under the caller's lock: tests and tools).
    pub fn blocks_after_bounded(&self, locator: &[BlockId], max: usize, max_bytes: usize) -> (Vec<StoredBlock>, bool) {
        let (refs, more) = self.refs_after(locator, max, max_bytes);
        (refs.iter().filter_map(|(_, r)| self.read(r)).collect(), more)
    }

    /// Up to `max` best-chain blocks after the first `locator` entry we share (genesis if none).
    pub fn blocks_after(&self, locator: &[BlockId], max: usize) -> Vec<StoredBlock> {
        self.blocks_after_bounded(locator, max, usize::MAX).0
    }

    /// The best-chain block at `height` with its stored bytes, read from disk (`None` for
    /// genesis, which has no stored record, and for heights above the tip).
    /// A block kept in digest form (`crate::prune`) comes with the dropped proofs empty: its
    /// statements and rewards, not a block to relay.
    pub fn best_block_at(&self, height: u64) -> Option<(BlockId, StoredBlock)> {
        let (id, r) = self.best_ref(height)?;
        match self.reader.read_statements(r) {
            Ok(b) => Some((id, b)),
            Err(e) => {
                eprintln!("z0d: block store read failed: {e}");
                None
            }
        }
    }

    /// The block at `height` on the best chain without its proofs: the header and seal from
    /// the record head, the statements from the statements index (the record is read whole
    /// only where the index has no entry yet), and the stored size of header, seal and body.
    /// For readers of statements and rewards: a whole block is hashed as it is read, and a
    /// cold store pays for every proof byte.
    pub fn best_block_lean_at(&self, height: u64) -> Option<(BlockId, StoredBlock, usize)> {
        let (id, r) = self.best_ref(height)?;
        let (header, seal, _) = self.reader.read_head(r).ok()?;
        let (_, body) = crate::rpc::statements_of(&self.statements, &self.reader, &id, r)?;
        Some((id, StoredBlock { header, seal, body }, (r.len as usize).saturating_sub(crate::store::HEAD - z0_mining::header::HEADER_BYTES)))
    }

    /// The body of the block at `height` on the best chain without its proofs, and its digests:
    /// a payment id binds the proof, which `best_block_lean_at` leaves out.
    pub fn best_body_digests_at(&self, height: u64) -> Option<(BlockId, BlockBody, z0_ledger::BodyDigest)> {
        let (id, r) = self.best_ref(height)?;
        let (_, body) = crate::rpc::digest_form_of(&self.statements, &self.reader, &id, r)?;
        let (body, _, digest) = crate::stripped::decode(&body)?;
        Some((id, body, digest))
    }

    /// Blocks below the tip before their proofs may be dropped; `None` on an archive node.
    pub fn prune_depth(&self) -> Option<u64> {
        self.prune_depth
    }

    /// How deep a reorganization this node can still make: the reorg horizon, or less on a
    /// node that keeps fewer blocks of proofs (`prune::limits` prunes only below it).
    pub fn reorg_horizon(&self) -> u64 {
        match self.prune_depth {
            Some(d) if self.prune_past_checkpoint => d.min(REORG_HORIZON),
            None if self.whole_from > 0 => (self.height() + 1).saturating_sub(self.whole_from).clamp(crate::prune::MIN_DEPTH, REORG_HORIZON),
            _ => REORG_HORIZON,
        }
    }

    pub fn set_prune_depth(&mut self, depth: Option<u64>) {
        self.prune_depth = depth;
        self.trim_reorg_data();
    }

    /// The lowest height from which an archive node has every proof (0: from the start).
    pub fn whole_from(&self) -> u64 {
        self.whole_from
    }

    /// For an archive node on a store pruned before (`prune::highest_dropped`): blocks below
    /// `height` are not whole, so it follows no reorganization that deep.
    pub fn set_whole_from(&mut self, height: u64) {
        self.whole_from = height;
        self.trim_reorg_data();
    }

    /// Undo data reaches as deep as the proofs kept. A start that replayed the store holds it
    /// for the longest horizon until the depth is set.
    fn trim_reorg_data(&mut self) {
        let horizon = self.reorg_horizon();
        if horizon < REORG_HORIZON {
            prune_reorg_data(&mut self.chain, horizon, self.params.finality_depth);
        }
    }

    /// Whether proofs go below the finalized height too, not only below the checkpoint.
    pub fn prunes_past_checkpoint(&self) -> bool {
        self.prune_past_checkpoint
    }

    pub fn set_prune_past_checkpoint(&mut self, on: bool) {
        self.prune_past_checkpoint = on;
        self.trim_reorg_data();
    }

    pub fn statements_index(&self) -> Arc<crate::statements::StatementsIndex> {
        self.statements.clone()
    }

    pub fn store_path(&self) -> std::path::PathBuf {
        self.dir.join("blocks.z0")
    }

    /// End of the last record of the block store.
    pub fn store_end(&self) -> u64 {
        self.store.end()
    }

    /// The best-chain block at `height` as stored, proofs included where it has them.
    pub fn best_block_whole(&self, height: u64) -> Option<StoredBlock> {
        let (_, r) = self.best_ref(height)?;
        self.read(&r)
    }

    /// The id of the best-chain block at `height` and where it is stored (not genesis). Cheap:
    /// read it with [`Node::block_reader`] after releasing the node lock.
    pub fn best_ref_at(&self, height: u64) -> Option<(BlockId, BlockRef)> {
        self.best_ref(height)
    }

    /// The id of the best-chain block at `height` if it has a stored record (not genesis).
    pub fn best_block_id_at(&self, height: u64) -> Option<BlockId> {
        self.best_ref(height).map(|(id, _)| id)
    }

    /// `getmemoryinfo`: process memory and approximate bytes of the larger parts.
    pub fn memory(&self) -> serde_json::Value {
        let l = self.chain.ledger().memory();
        let (rss, peak) = process_memory();
        serde_json::json!({
            "rss_bytes": rss,
            "peak_rss_bytes": peak,
            "ledger": {
                "blocks": l.blocks,
                "bodies_held": l.bodies_held,
                "block_map_bytes": l.block_map,
                "body_bytes": l.bodies,
                "chain_bytes": l.chain,
                "undo_records": l.undo_records,
                "undo_bytes": l.undo,
                "nullifier_bytes": l.nullifiers,
                "commitment_bytes": l.commitments,
                "fact_bytes": l.facts,
                "archive_cache_bytes": l.archive_cache,
                "archive_base": self.chain.ledger().archive_base(),
            },
            "headers": self.chain.headers_held(),
            "block_refs_cache_bytes": self.refs.cache_bytes(),
            "leaf_index_bytes": self.leaves.heap_bytes(),
            "block_index": self.blocks.len(),
            "mempool_bytes": self.mempool.bytes(),
            "stake_pool_bytes": self.stake_pool.bytes(),
        })
    }

    /// Canonical encodings used on the wire.
    pub fn encode_body(body: &BlockBody) -> Vec<u8> {
        encode_body(body)
    }
}

/// Admit a private payment: cheap checks under the node lock, proof verification WITHOUT the
/// lock (it can take seconds), then insertion after re-checking against the then-current tip.
/// Returns the id and the context the proof was verified against (`parent_height` = the
/// reference height).
pub fn submit_payment(
    node: &Mutex<Node>,
    statement: Vec<u8>,
    proof: Vec<u8>,
    reference_height: Option<u64>,
    proof_suite: u16,
) -> Result<(PaymentId, TransportContext), PaymentRefusal> {
    let (checked, verifier) = lock_node(&node).payment_precheck(statement, proof, reference_height, proof_suite)?;
    verifier.verify(&checked.tx.statement, &checked.tx.proof, &checked.context).map_err(PaymentRefusal::Proof)?;
    let context = checked.context.clone();
    let id = lock_node(&node).payment_insert(checked)?;
    Ok((id, context))
}

/// Admission rounds of [`submit_stake`] before a transaction whose context keeps changing is
/// refused (evidence carries two proofs, so it may take one round more than the others).
const STAKE_ADMISSION_ROUNDS: usize = 4;

/// Admit a stake transaction with its proof verified WITHOUT the node lock: every
/// cheap check runs under the lock, the deferred proof verifications run after releasing it,
/// then the admission repeats and takes the verified proofs as checked (`stake_gate`).
/// Finality votes (kind 5, signatures only) are admitted in the first round.
pub fn submit_stake(node: &Mutex<Node>, tx: StakeTx) -> Result<(z0_relation::Digest64, z0_ledger::StakeSummary), StakeRefusal> {
    // The memory-hard work of a free registration is evaluated here, not under the lock, and
    // only for one the pool has room for. No node lock inside the slot: blocks are connected
    // under it and wait for a slot.
    let work = match tx.kind {
        z0_ledger::StakeKind::FreeRegistration => {
            let n = lock_node(node);
            n.stake_pool.check_room(&tx)?;
            n.chain().ledger().free_registration_work(&tx)
        }
        _ => None,
    };
    if let Some(work) = work {
        if !in_verify_slot(|| work.holds()) {
            return Err(StakeRefusal::Invalid(z0_ledger::StakeReject::FreeRegistration(z0_ledger::freereg::FreeRegReject::Work)));
        }
        lock_node(node).chain().ledger().free_registration_work_held(&work);
    }
    for _ in 0..STAKE_ADMISSION_ROUNDS {
        let (result, jobs) = {
            let mut n = lock_node(&node);
            crate::stake_gate::collect(|| n.submit_stake(tx.clone()))
        };
        if jobs.is_empty() {
            return result;
        }
        for job in &jobs {
            job.run().map_err(|e| StakeRefusal::Invalid(z0_ledger::StakeReject::Proof(e)))?;
        }
    }
    Err(StakeRefusal::ChainChanged)
}

/// A block decoded, hashed and encoded as a store record outside the node lock. Each proof is
/// hashed once, here; the chain and the ledger take the digests from it.
pub struct Incoming {
    header: ChildHeader,
    seal: BlockSeal,
    body: BlockBody,
    stake: Vec<StakeTx>,
    digest: BodyDigest,
    id: BlockId,
    record: Record,
}

impl Incoming {
    pub fn decode(header: &[u8], seal: &[u8], body: &[u8]) -> Result<Self, NodeError> {
        let h = ChildHeader::from_bytes(header).ok_or(NodeError::BadEncoding("header"))?;
        let s = BlockSeal::from_bytes(seal).ok_or(NodeError::BadEncoding("seal"))?;
        let (b, stake) = decode_block_body(body).ok_or(NodeError::BadEncoding("body"))?;
        let digest = BodyDigest::of(&b, &stake);
        let id = block_id_of_digest(&h.parent, h.height, &digest);
        Ok(Self { record: Record::new(header, seal, body, &id), header: h, seal: s, body: b, stake, digest, id })
    }

    /// A block in digest form (`crate::stripped`), stored as it came.
    pub fn digest_form(header: &[u8], seal: &[u8], body: &[u8]) -> Result<Self, NodeError> {
        let h = ChildHeader::from_bytes(header).ok_or(NodeError::BadEncoding("header"))?;
        let s = BlockSeal::from_bytes(seal).ok_or(NodeError::BadEncoding("seal"))?;
        let (b, stake, digest) = crate::stripped::decode(body).ok_or(NodeError::BadEncoding("body"))?;
        let id = block_id_of_digest(&h.parent, h.height, &digest);
        Ok(Self { record: Record::stripped(header, seal, body, &id), header: h, seal: s, body: b, stake, digest, id })
    }

    /// A block rebuilt by compact relay, whose transaction digests were taken from exactly
    /// these transactions' bytes.
    pub fn rebuilt(b: &crate::compact::RelayBlock) -> Result<Self, NodeError> {
        let h = ChildHeader::from_bytes(&b.header).ok_or(NodeError::BadEncoding("header"))?;
        let s = BlockSeal::from_bytes(&b.seal).ok_or(NodeError::BadEncoding("seal"))?;
        let digest = z0_mining::header::body_digest_from(&b.body, &b.stake, &b.payment_digests, &b.stake_digests).ok_or(NodeError::BadEncoding("body"))?;
        let id = block_id_of_digest(&h.parent, h.height, &digest);
        let record = Record::new(&b.header, &b.seal, &b.body_bytes(), &id);
        Ok(Self { header: h, seal: s, body: b.body.clone(), stake: b.stake.clone(), digest, id, record })
    }

    pub fn id(&self) -> BlockId {
        self.id
    }

    pub fn height(&self) -> u64 {
        self.header.height
    }

    /// Whether this digest form drops a stake proof ([`crate::epochs::drops_stake`]).
    pub fn drops_stake(&self) -> bool {
        crate::epochs::drops_stake(&self.stake, &self.digest)
    }

    pub fn parent(&self) -> &BlockId {
        &self.header.parent
    }

    /// Whether the block carries payment or stake transactions.
    pub fn has_transactions(&self) -> bool {
        !self.body.payments.is_empty() || !self.stake.is_empty()
    }
}

/// The node behind `m`. A thread that panicked while holding it may have left the chain state
/// half updated, so the process ends instead of going on with it: the next start replays the
/// store, and the service manager starts it again.
pub fn lock_node(m: &Mutex<Node>) -> NodeGuard<'_> {
    let guard = m.lock().unwrap_or_else(|_| {
        eprintln!("z0d: a thread failed while holding the node; exiting, the next start replays the store");
        std::process::exit(70)
    });
    NodeGuard { guard, since: Instant::now() }
}

/// The node under its lock. With `Z0D_LOCK_TRACE` set to a number of milliseconds, a hold
/// longer than that is reported with the stack that released it.
pub struct NodeGuard<'a> {
    guard: MutexGuard<'a, Node>,
    since: Instant,
}

impl Deref for NodeGuard<'_> {
    type Target = Node;
    fn deref(&self) -> &Node {
        &self.guard
    }
}

impl DerefMut for NodeGuard<'_> {
    fn deref_mut(&mut self) -> &mut Node {
        &mut self.guard
    }
}

impl Drop for NodeGuard<'_> {
    fn drop(&mut self) {
        if let Some(limit) = lock_trace() {
            let held = self.since.elapsed();
            if held >= limit {
                eprintln!("z0d: node lock held {:.2} s, released at\n{}", held.as_secs_f64(), std::backtrace::Backtrace::force_capture());
            }
        }
    }
}

fn lock_trace() -> Option<Duration> {
    static LIMIT: OnceLock<Option<Duration>> = OnceLock::new();
    *LIMIT.get_or_init(|| std::env::var("Z0D_LOCK_TRACE").ok().and_then(|v| v.trim().parse::<u64>().ok()).map(Duration::from_millis))
}

/// Submit a block with the node lock held for validation only: decoding and hashing happen
/// before it, the fsync after it. The block is synced before this returns, so a caller relays
/// or reports only durable blocks. Other threads may see the block before its fsync; a crash
/// in that window loses it as if it had never arrived (the store drops the torn tail on open).
pub fn submit_block(node: &Mutex<Node>, block: Incoming, now: u64) -> Result<Submitted, NodeError> {
    let submitted = lock_node(&node).submit_incoming(block, now);
    synced(node, submitted)
}

/// Run the sync `Node::submit_incoming` left owed. Call it without holding the node lock.
pub fn synced(node: &Mutex<Node>, submitted: Result<(Submitted, PendingSync), NodeError>) -> Result<Submitted, NodeError> {
    let (outcome, sync) = submitted?;
    if let Err(e) = sync.run() {
        return Err(lock_node(&node).poison(e));
    }
    let (due, writer) = {
        let mut n = lock_node(&node);
        (n.checkpoint_due.take(), n.checkpoint_writer.clone())
    };
    if let Some(e) = due.and_then(|due| writer.write(due).err()) {
        eprintln!("z0d: checkpoint not written: {e}");
    }
    // A reorganization may also come from a followed branch, whatever this block's outcome.
    return_folded(node);
    Ok(outcome)
}

/// Give the mempool back the payments of blocks a reorganization disconnected, and the ones
/// this node folded into them, through the usual admission (proofs checked without the node
/// lock). One the new chain no longer allows (spent, expired, anchor gone) is refused like any
/// other payment.
pub fn return_folded(node: &Mutex<Node>) -> usize {
    let back = std::mem::take(&mut lock_node(&node).folded_back);
    if back.is_empty() {
        return 0;
    }
    back.into_iter().filter(|tx| submit_payment(node, tx.statement.clone(), tx.proof.clone(), Some(tx.reference_height), tx.proof_suite).is_ok()).count()
}

/// The ledger id of the block with this header and body (`None` if either does not decode).
/// Needs no node state: decode outside the node lock.
pub fn block_id_of(header: &[u8], body: &[u8]) -> Option<BlockId> {
    let h = ChildHeader::from_bytes(header)?;
    let (b, stake) = decode_block_body(body)?;
    Some(block_id_full(&h.parent, h.height, &b, &stake))
}

/// Most reward accounts waiting for a claim on one node.
pub const MAX_CLAIM_REQUESTS: usize = 4096;

/// Room left in a template for the header commitment and the rewards (at most
/// `MAX_BLOCK_REWARD_OUTPUTS` outputs and openings of `MAX_REWARD_OPENING_BYTES`).
pub const TEMPLATE_REWARD_RESERVE: usize =
    64 + 4 + 64 * z0_ledger::MAX_BLOCK_REWARD_OUTPUTS + 4 + z0_ledger::MAX_BLOCK_REWARD_OUTPUTS * (4 + z0_ledger::issuance::MAX_REWARD_OPENING_BYTES);

/// Keep, in order, the payments and then the stake transactions that fit the consensus block
/// byte limit, leaving [`TEMPLATE_REWARD_RESERVE`] for the rewards. A transaction that does not
/// fit is skipped; a smaller one after it may still fit.
pub fn fit_block_bytes(
    limits: &z0_ledger::BlockLimits,
    payments: Vec<z0_ledger::PaymentTx>,
    stake: Vec<z0_ledger::stake::StakeTx>,
) -> (Vec<z0_ledger::PaymentTx>, Vec<z0_ledger::stake::StakeTx>) {
    fit_block_bytes_with(limits, payments, stake, None)
}

/// As [`fit_block_bytes`], for a block that also carries `aggregate`.
pub fn fit_block_bytes_with(
    limits: &z0_ledger::BlockLimits,
    payments: Vec<z0_ledger::PaymentTx>,
    stake: Vec<z0_ledger::stake::StakeTx>,
    aggregate: Option<&z0_ledger::aggregate::AggregateSection>,
) -> (Vec<z0_ledger::PaymentTx>, Vec<z0_ledger::stake::StakeTx>) {
    let Some(max) = limits.max_block_bytes else { return (payments, stake) };
    let body = |p: Vec<z0_ledger::PaymentTx>| BlockBody { header_commitment: [0; 64], reward_outputs: vec![], payments: p, reward_openings: vec![], aggregate: aggregate.cloned() };
    let base = z0_ledger::encode_block_body(&body(vec![]), &[]).len();
    let budget = max.saturating_sub(TEMPLATE_REWARD_RESERVE);
    let mut used = base;
    let mut kept_p = Vec::new();
    for p in payments {
        let size = z0_ledger::encode_block_body(&body(vec![p.clone()]), &[]).len() - base;
        if used + size <= budget {
            used += size;
            kept_p.push(p);
        }
    }
    let mut kept_s = Vec::new();
    for s in stake {
        // Counted with its own stake-section framing: a few bytes over, never under.
        let size = z0_ledger::encode_block_body(&body(vec![]), std::slice::from_ref(&s)).len() - base;
        if used + size <= budget {
            used += size;
            kept_s.push(s);
        }
    }
    (kept_p, kept_s)
}

fn nullifiers_of(payments: &[z0_ledger::PaymentTx]) -> HashSet<z0_relation::Digest64> {
    payments.iter().filter_map(|p| z0_relation::PaymentStatement::from_bytes(&p.statement).ok()).flat_map(|s| s.input_nullifiers).collect()
}

/// Why a payout address cannot be named in a block.
fn unregistered_reason(to: &str) -> String {
    match z0_address::short::is_short_address(to) {
        true => format!("payout {} is not a registered address: give the long address", z0_address::short_form(to)),
        false => format!("payout {} is not a registered address", z0_address::short_form(to)),
    }
}

#[cfg(test)]
mod remembering_tests {
    use super::*;

    /// Accepts proof `[1]` only, slowly; counts real verifications.
    struct Slow(AtomicUsize);
    impl PaymentProofVerifier for Slow {
        fn verify(&self, _: &[u8], proof: &[u8], _: &TransportContext) -> Result<(), String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(300));
            (proof == [1]).then_some(()).ok_or_else(|| "bad proof".into())
        }
    }

    fn context() -> TransportContext {
        TransportContext { chain_id: [1; 32], protocol_version: 1, validation_tag: [2; 32], anchor: [3; 64], origin_count: 4, origin_root: [5; 64], parent_height: 6 }
    }

    #[test]
    fn the_same_payment_relayed_at_once_is_verified_once() {
        let slow = Arc::new(Slow(AtomicUsize::new(0)));
        let v = Remembering::new(slow.clone());
        for (proof, want, verified) in [([1u8], Ok(()), 1), ([2u8], Err("bad proof".to_string()), 2)] {
            let outs: Vec<_> = std::thread::scope(|s| (0..6).map(|_| s.spawn(|| v.verify(b"s", &proof, &context()))).collect::<Vec<_>>().into_iter().map(|h| h.join().unwrap()).collect());
            assert!(outs.iter().all(|o| *o == want), "{outs:?}");
            assert_eq!(slow.0.load(Ordering::SeqCst), verified);
            assert!(v.running.lock().unwrap_or_else(|e| e.into_inner()).is_empty());
        }
        // Accepted is remembered; a refusal is verified again.
        assert!(v.verify(b"s", &[1], &context()).is_ok());
        assert!(v.verify(b"s", &[2], &context()).is_err());
        assert_eq!(slow.0.load(Ordering::SeqCst), 3);
    }
}

#[cfg(test)]
mod checkpoint_tests {
    use super::*;

    #[test]
    fn checkpoints_match_their_heights_only() {
        assert_eq!(CHECKPOINTS_MAIN.len() % 32, 0);
        assert!(checkpoint_height() >= 53_000);
        let mut first = [0u8; 64];
        first[..32].copy_from_slice(&hex::decode("4604fd4c0189375ba5b9bedea6a5ab2f552d6d34ba3d39e1cad7ba0774721f40").unwrap());
        assert!(assumed_valid(1, &first));
        assert!(!assumed_valid(0, &first));
        assert!(!assumed_valid(2, &first));
        assert!(!assumed_valid(checkpoint_height() + 1, &first));
        first[5] ^= 1;
        assert!(!assumed_valid(1, &first));
    }
}
