//! Aggregated payments on the node: the ledger rules of the configured aggregation pins, and
//! the producer side, which folds a template's payments into one root proof.
//!
//! Wallets keep sending plain payments and the mempool keeps holding them. Only a template
//! changes: when the rules are active and a root prover is set, the payments of covered leaf
//! suites leave the block as plain payments and come back aggregated, with one section. Roots
//! are proved on a worker thread, never under the node lock: a template asks for the root of
//! its selection, gets it if it is ready, and otherwise starts it and carries plain payments
//! until a later template finds it.

use std::collections::{HashMap, HashSet, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::{Arc, Mutex};

use sha3::{Digest, Sha3_512};
use z0_ledger::aggregate::{self, AggregateSection, AggregationRules, Entry, LeafKey, RootProofVerifier};
use z0_ledger::{BlockId, Ledger, PaymentTx};
use z0_relation::{Digest64, PaymentStatement};

use crate::node::{NodeError, NodeSuite};
use crate::params::AggregationPins;

/// Makes the root verifier of the aggregation pins instead of its key package (test hook).
pub type RootLoader = dyn Fn(&AggregationPins) -> Box<dyn RootProofVerifier> + Send + Sync;

/// The root verifier of `pins` from its key package. This build verifies no root kind yet, so
/// a node whose network has aggregation rules refuses to start rather than refuse blocks its
/// peers accept.
pub fn root_verifier(pins: &AggregationPins, _dir: &Path) -> Result<Box<dyn RootProofVerifier>, NodeError> {
    Err(NodeError::Params(format!(
        "aggregation: this z0d build verifies no root kind `{}` (root suite {}); refusing to start",
        pins.kind, pins.root_suite
    )))
}

/// Roots remembered per generation; two generations at most.
const REMEMBERED_ROOTS: usize = 1024;

/// The root verifier the ledger and the block prefetch share: a root verified ahead of its
/// block, without the node lock, is not verified again when the block connects. Only roots
/// that verified are remembered.
pub struct RememberingRoot {
    inner: Box<dyn RootProofVerifier>,
    accepted: Mutex<(HashSet<Digest64>, HashSet<Digest64>)>,
}

impl RememberingRoot {
    pub fn new(inner: Box<dyn RootProofVerifier>) -> Self {
        Self { inner, accepted: Mutex::default() }
    }

    fn key(digest: &Digest64, count: u32, proof: &[u8]) -> Digest64 {
        let mut h = Sha3_512::new();
        h.update(b"z0.node.root-proof.v1");
        h.update(digest);
        h.update(count.to_be_bytes());
        h.update(Sha3_512::digest(proof));
        h.finalize().into()
    }

    /// Take this root as verified without checking it (a checkpointed block).
    pub fn assume(&self, digest: &Digest64, count: u32, proof: &[u8]) {
        let key = Self::key(digest, count, proof);
        let mut seen = self.accepted.lock().unwrap_or_else(|e| e.into_inner());
        if seen.0.len() >= REMEMBERED_ROOTS {
            seen.1 = std::mem::take(&mut seen.0);
        }
        seen.0.insert(key);
    }

    /// Whether this root was verified.
    pub fn accepted(&self, digest: &Digest64, count: u32, proof: &[u8]) -> bool {
        let key = Self::key(digest, count, proof);
        let seen = self.accepted.lock().unwrap_or_else(|e| e.into_inner());
        seen.0.contains(&key) || seen.1.contains(&key)
    }
}

impl RootProofVerifier for RememberingRoot {
    fn verify(&self, digest: &Digest64, count: u32, proof: &[u8]) -> Result<(), String> {
        let key = Self::key(digest, count, proof);
        {
            let seen = self.accepted.lock().unwrap_or_else(|e| e.into_inner());
            if seen.0.contains(&key) || seen.1.contains(&key) {
                return Ok(());
            }
        }
        self.inner.verify(digest, count, proof)?;
        let mut seen = self.accepted.lock().unwrap_or_else(|e| e.into_inner());
        if seen.0.len() >= REMEMBERED_ROOTS {
            seen.1 = std::mem::take(&mut seen.0);
        }
        seen.0.insert(key);
        Ok(())
    }
}

/// The ledger's handle on a shared [`RememberingRoot`].
pub struct SharedRoot(pub Arc<RememberingRoot>);

impl RootProofVerifier for SharedRoot {
    fn verify(&self, digest: &Digest64, count: u32, proof: &[u8]) -> Result<(), String> {
        self.0.verify(digest, count, proof)
    }
}

/// The ledger rules of `pins`. Each leaf's key is the pinned manifest of its payment suite.
pub fn rules(pins: &AggregationPins, suites: &[NodeSuite], verifier: Box<dyn RootProofVerifier>) -> Result<AggregationRules, NodeError> {
    pins.check().map_err(NodeError::Params)?;
    if suites.iter().any(|s| s.suite == pins.root_suite) {
        return Err(NodeError::Params(format!("aggregation: root suite {} is a payment suite id", pins.root_suite)));
    }
    let mut leaves = Vec::with_capacity(pins.leaves.len());
    for l in &pins.leaves {
        let s = suites.iter().find(|s| s.suite == *l).ok_or_else(|| NodeError::Params(format!("aggregation: leaf suite {l} is not a configured payment suite")))?;
        let key = hex::decode(&s.manifest_sha3_512).ok().and_then(|b| Digest64::try_from(b).ok()).ok_or_else(|| NodeError::Params(format!("aggregation: suite {l} has no manifest digest")))?;
        leaves.push(LeafKey { suite: *l, key });
    }
    Ok(AggregationRules {
        root_suite: pins.root_suite,
        activation_height: pins.activation_height,
        sunset_height: pins.sunset_height,
        max_root_proof_bytes: pins.max_root_proof_bytes as usize,
        leaves,
        verifier,
    })
}

/// One payment as the root prover folds it.
pub struct Leaf<'a> {
    pub entry: &'a Entry,
    pub statement: &'a [u8],
    pub proof: &'a [u8],
}

/// Proves a root over leaf proofs. The real prover comes with the root key package.
pub trait RootProver: Send + Sync {
    /// A root proof for `digest` over `leaves`, in this order.
    fn prove(&self, digest: &Digest64, leaves: &[Leaf<'_>]) -> Result<Vec<u8>, String>;
}

/// Fewest payments worth a root proof.
pub const MIN_FOLD: usize = 2;

/// What folding a selection of payments needs. Everything is owned, so the root can be
/// proved away from the ledger and the node lock.
#[derive(Clone)]
pub struct FoldPlan {
    /// The root's public input (`aggregate::statement_digest`).
    pub digest: Digest64,
    root_suite: u16,
    max_root_proof_bytes: usize,
    plain: Vec<PaymentTx>,
    /// Covered payments in canonical order, with their entries.
    folded: Vec<(PaymentTx, Entry)>,
}

/// The fold of `payments` for the block at `height`. `None`: the rules are not active, or
/// fewer than [`MIN_FOLD`] payments are covered.
pub fn plan(ledger: &Ledger, height: u64, payments: &[PaymentTx]) -> Option<FoldPlan> {
    let rules = ledger.aggregation_rules().filter(|r| r.active_at(height))?;
    let mut plain = Vec::new();
    let mut folded: Vec<(PaymentTx, Entry)> = Vec::new();
    for tx in payments {
        let covered = (!aggregate::is_aggregated(tx.proof_suite)).then(|| rules.leaf_key(tx.proof_suite)).flatten();
        let context = PaymentStatement::from_bytes(&tx.statement).ok().and_then(|s| ledger.context_at(s.anchor, tx.reference_height));
        match covered.zip(context) {
            Some((key, context)) => {
                let entry = Entry { leaf_suite: tx.proof_suite, leaf_key: *key, statement: Sha3_512::digest(&tx.statement).into(), context };
                folded.push((tx.clone(), entry));
            }
            None => plain.push(tx.clone()),
        }
    }
    if folded.len() < MIN_FOLD {
        return None;
    }
    folded.sort_by(|a, b| a.1.statement.cmp(&b.1.statement));
    let entries: Vec<Entry> = folded.iter().map(|(_, e)| e.clone()).collect();
    let digest = aggregate::statement_digest(ledger.params(), rules.root_suite, &entries);
    let max_root_proof_bytes = rules.max_root_proof_bytes.min(aggregate::MAX_ROOT_PROOF_BYTES);
    Some(FoldPlan { digest, root_suite: rules.root_suite, max_root_proof_bytes, plain, folded })
}

impl FoldPlan {
    /// The block's payments with `root_proof`: the plain ones in their order, then the folded
    /// ones with empty proofs, and the section.
    pub fn apply(self, root_proof: Vec<u8>) -> (Vec<PaymentTx>, AggregateSection) {
        let count = self.folded.len() as u32;
        let mut payments = self.plain;
        payments.extend(self.folded.into_iter().map(|(tx, _)| PaymentTx {
            statement: tx.statement,
            proof: vec![],
            reference_height: tx.reference_height,
            proof_suite: aggregate::AGGREGATED | tx.proof_suite,
        }));
        (payments, AggregateSection { version: aggregate::SECTION_VERSION, root_suite: self.root_suite, count, root_proof })
    }

    fn prove(&self, prover: &dyn RootProver) -> Result<Vec<u8>, String> {
        let leaves: Vec<Leaf<'_>> = self.folded.iter().map(|(tx, e)| Leaf { entry: e, statement: &tx.statement, proof: &tx.proof }).collect();
        let proof = prover.prove(&self.digest, &leaves)?;
        if proof.is_empty() || proof.len() > self.max_root_proof_bytes {
            return Err(format!("root proof of {} bytes is outside the limit", proof.len()));
        }
        Ok(proof)
    }
}

/// Roots kept per tip; a pool polling templates finds its selection's root here.
const KEPT_ROOTS: usize = 8;

/// Bytes of folded payments kept for a reorganization.
const FOLDED_BYTES: usize = 64 << 20;

/// The plain payments this node folded, by statement digest, oldest first: a block of them
/// that a reorganization disconnects has no proofs to give back.
#[derive(Default)]
struct Folded {
    txs: HashMap<Digest64, PaymentTx>,
    order: VecDeque<Digest64>,
    bytes: usize,
}

impl Folded {
    fn keep(&mut self, plan: &FoldPlan) {
        for (tx, e) in &plan.folded {
            if self.txs.contains_key(&e.statement) {
                continue;
            }
            self.bytes += tx.statement.len() + tx.proof.len();
            self.txs.insert(e.statement, tx.clone());
            self.order.push_back(e.statement);
        }
        while self.bytes > FOLDED_BYTES {
            let Some(old) = self.order.pop_front() else { break };
            if let Some(tx) = self.txs.remove(&old) {
                self.bytes -= tx.statement.len() + tx.proof.len();
            }
        }
    }
}

#[derive(Default)]
struct Roots {
    tip: Option<BlockId>,
    /// Proved roots by statement digest; `None`: failed, not tried again on this tip.
    done: Vec<(Digest64, Option<Vec<u8>>)>,
    busy: bool,
}

/// Proves roots on its own thread, one at a time, and keeps the results of the current tip.
pub struct RootWorker {
    prover: Arc<dyn RootProver>,
    roots: Arc<Mutex<Roots>>,
    folded: Mutex<Folded>,
}

impl RootWorker {
    pub fn new(prover: Arc<dyn RootProver>) -> Self {
        Self { prover, roots: Arc::default(), folded: Mutex::default() }
    }

    /// The folded payments `back` takes (in the order they were folded): those of blocks
    /// a reorganization disconnected, whose inputs are unspent again.
    pub fn folded_back(&self, back: impl Fn(&PaymentTx) -> bool) -> Vec<PaymentTx> {
        let f = self.folded.lock().unwrap_or_else(|e| e.into_inner());
        f.order.iter().filter_map(|d| f.txs.get(d)).filter(|tx| back(tx)).cloned().collect()
    }

    /// The root proof of `plan` on `tip` if it is ready. Otherwise the worker starts on it
    /// (unless it is busy) and the caller mines plain payments this time.
    pub fn root(&self, tip: &BlockId, plan: &FoldPlan) -> Option<Vec<u8>> {
        let mut r = self.roots.lock().unwrap_or_else(|e| e.into_inner());
        if r.tip != Some(*tip) {
            r.tip = Some(*tip);
            r.done.clear();
        }
        if let Some((_, proof)) = r.done.iter().find(|(d, _)| *d == plan.digest) {
            if proof.is_some() {
                self.folded.lock().unwrap_or_else(|e| e.into_inner()).keep(plan);
            }
            return proof.clone();
        }
        if r.busy {
            return None;
        }
        r.busy = true;
        let (prover, roots, plan, tip) = (self.prover.clone(), self.roots.clone(), plan.clone(), *tip);
        std::thread::spawn(move || {
            // A failing or panicking prover costs this root, never the node.
            let proof = match catch_unwind(AssertUnwindSafe(|| plan.prove(prover.as_ref()))) {
                Ok(Ok(p)) => Some(p),
                Ok(Err(e)) => {
                    eprintln!("z0d: root of {} payments not proved: {e}", plan.folded.len());
                    None
                }
                Err(_) => {
                    eprintln!("z0d: the root prover panicked; payments stay plain");
                    None
                }
            };
            let mut r = roots.lock().unwrap_or_else(|e| e.into_inner());
            r.busy = false;
            if r.tip == Some(tip) {
                r.done.push((plan.digest, proof));
                if r.done.len() > KEPT_ROOTS {
                    r.done.remove(0);
                }
            }
        });
        None
    }

    /// Whether a root is being proved.
    pub fn busy(&self) -> bool {
        self.roots.lock().unwrap_or_else(|e| e.into_inner()).busy
    }
}
