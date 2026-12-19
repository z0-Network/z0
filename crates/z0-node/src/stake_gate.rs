//! Stake proof verification outside the node lock.
//!
//! Stake admission (`Node::submit_stake`) runs the ledger's full check against the next block,
//! and that check calls the stake proof verifier, which for the SA2 suites takes as long as a
//! payment proof. Holding the node lock for it would stall block acceptance, RPC and relay for
//! every stake transaction a peer sends. The ledger derives the verifier's context itself, so
//! the node cannot verify first and check later the way payments do (`node::submit_payment`).
//!
//! Instead every stake verifier the node hands the ledger is wrapped in a [`Deferring`]
//! verifier, and [`crate::node::submit_stake`] admits in rounds:
//!
//! 1. under the lock, inside [`collect`]: the ledger runs every cheap check; when it reaches a
//!    proof, the wrapper records the exact call (verifier, statement, proof, ledger-derived
//!    context) as a [`Job`] and refuses with [`DEFERRED`], so the admission stops there;
//! 2. without the lock: each job runs the real verifier; a failure is the transaction's
//!    refusal (an invalid proof); a success is remembered by its exact call;
//! 3. under the lock again: the same admission, where the wrapper answers a remembered call
//!    without verifying (the ledger then caches the fact as usual). Evidence carries two
//!    proofs, so a transaction may take one more round; the chain moving on meanwhile can
//!    change the context, which defers again (bounded: then refused as `ChainChanged`).
//!
//! Outside [`collect`] (block connection, template selection, pool pruning) the wrapper is
//! transparent: it always runs the real verifier. A remembered call is only ever one the real
//! verifier accepted with exactly these bytes and this context, so no check is skipped.
//!
//! A block works the same way: its stake section is staged inside [`collect`] under the lock
//! (`Node::block_proofs`), the jobs run without it, and the block is then connected inside
//! [`with_remembered`], where a remembered call is accepted and any other is verified at once.

use std::cell::{Cell, RefCell};
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use sha3::{Digest, Sha3_512};
use z0_ledger::{StakeParams, StakeProofVerifier};
use z0_relation::Digest64;
use z0_stake::{TransportAttestationContext, TransportBondCreateContext, TransportBondExitContext, TransportUnbondContext};

/// The refusal a [`Deferring`] verifier returns while collecting (never reaches a caller of
/// `node::submit_stake`).
pub const DEFERRED: &str = "z0.node: stake proof verification deferred until the node lock is released";

/// Verified calls remembered for the next admission round.
const MAX_REMEMBERED: usize = 4096;

#[derive(Clone, Debug)]
enum Call {
    Create(TransportBondCreateContext),
    Exit(TransportBondExitContext),
    Attestation(TransportAttestationContext),
    Session(TransportAttestationContext, [u8; 32]),
    Unbond(TransportUnbondContext),
}

fn run(v: &dyn StakeProofVerifier, statement: &[u8], proof: &[u8], call: &Call) -> Result<(), String> {
    crate::node::in_verify_slot(|| match call {
        Call::Create(c) => v.verify_bond_create(statement, proof, c),
        Call::Exit(c) => v.verify_bond_exit(statement, proof, c),
        Call::Attestation(c) => v.verify_attestation(statement, proof, c),
        Call::Session(c, duty) => v.verify_session_registration(statement, proof, c, duty),
        Call::Unbond(c) => v.verify_unbond(statement, proof, c),
    })
}

/// Calls the real verifier accepted, bounded (oldest forgotten first).
#[derive(Default)]
struct Remembered {
    set: HashSet<Digest64>,
    order: VecDeque<Digest64>,
}

/// One deferred proof verification: run it without the node lock.
pub struct Job {
    verifier: Arc<dyn StakeProofVerifier>,
    remembered: Arc<Mutex<Remembered>>,
    statement: Vec<u8>,
    proof: Vec<u8>,
    call: Call,
    key: Digest64,
}

impl Job {
    /// Verify with the real verifier; on success the next admission round accepts this call.
    pub fn run(&self) -> Result<(), String> {
        run(self.verifier.as_ref(), &self.statement, &self.proof, &self.call)?;
        let mut r = self.remembered.lock().unwrap_or_else(|e| e.into_inner());
        if r.set.insert(self.key) {
            r.order.push_back(self.key);
            while r.order.len() > MAX_REMEMBERED {
                if let Some(old) = r.order.pop_front() {
                    r.set.remove(&old);
                }
            }
        }
        Ok(())
    }

    /// Remember this call as verified without running it (a checkpointed block).
    pub fn assume(&self) {
        let mut r = self.remembered.lock().unwrap_or_else(|e| e.into_inner());
        if r.set.insert(self.key) {
            r.order.push_back(self.key);
            while r.order.len() > MAX_REMEMBERED {
                if let Some(old) = r.order.pop_front() {
                    r.set.remove(&old);
                }
            }
        }
    }

    /// Proof bytes this job verifies (rate limits).
    pub fn proof_bytes(&self) -> usize {
        self.proof.len()
    }
}

thread_local! {
    /// `Some` while this thread runs an admission inside [`collect`].
    static COLLECTING: RefCell<Option<Vec<Job>>> = const { RefCell::new(None) };
    /// True while this thread runs `f` of [`with_remembered`].
    static REMEMBERED: Cell<bool> = const { Cell::new(false) };
}

/// Run `f` (an admission under the node lock) with every stake verifier deferring: returns
/// `f`'s result and the proof verifications it deferred.
pub fn collect<T>(f: impl FnOnce() -> T) -> (T, Vec<Job>) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            COLLECTING.with(|c| c.borrow_mut().take());
        }
    }
    COLLECTING.with(|c| *c.borrow_mut() = Some(Vec::new()));
    let reset = Reset;
    let out = f();
    let jobs = COLLECTING.with(|c| c.borrow_mut().take()).unwrap_or_default();
    drop(reset);
    (out, jobs)
}

/// Run `f` (a block connection under the node lock) with every stake verifier accepting the
/// calls its jobs verified, and verifying any other call at once.
pub fn with_remembered<T>(f: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            REMEMBERED.with(|r| r.set(false));
        }
    }
    REMEMBERED.with(|r| r.set(true));
    let _reset = Reset;
    f()
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// A stake verifier that defers its work while [`collect`] runs on this thread and is the plain
/// verifier otherwise.
pub struct Deferring {
    id: u64,
    inner: Arc<dyn StakeProofVerifier>,
    remembered: Arc<Mutex<Remembered>>,
}

impl Deferring {
    pub fn new(inner: Box<dyn StakeProofVerifier>) -> Self {
        Self { id: NEXT_ID.fetch_add(1, Ordering::Relaxed), inner: Arc::from(inner), remembered: Arc::default() }
    }

    fn key(&self, statement: &[u8], proof: &[u8], call: &Call) -> Digest64 {
        let mut h = Sha3_512::new();
        h.update(b"z0.node.stake-gate.v1");
        h.update(self.id.to_be_bytes());
        h.update((statement.len() as u64).to_be_bytes());
        h.update(statement);
        h.update((proof.len() as u64).to_be_bytes());
        h.update(proof);
        // The contexts are plain data; their Debug form names every field and value.
        h.update(format!("{call:?}").as_bytes());
        h.finalize().into()
    }

    fn check(&self, statement: &[u8], proof: &[u8], call: Call) -> Result<(), String> {
        if crate::node::replaying() && self.inner.enabled() {
            return Ok(());
        }
        let collecting = COLLECTING.with(|c| c.borrow().is_some());
        if !(collecting || REMEMBERED.with(Cell::get)) || !self.inner.enabled() {
            return run(self.inner.as_ref(), statement, proof, &call);
        }
        let key = self.key(statement, proof, &call);
        if self.remembered.lock().unwrap_or_else(|e| e.into_inner()).set.contains(&key) {
            return Ok(());
        }
        if !collecting {
            return run(self.inner.as_ref(), statement, proof, &call);
        }
        let job = Job { verifier: self.inner.clone(), remembered: self.remembered.clone(), statement: statement.to_vec(), proof: proof.to_vec(), call, key };
        COLLECTING.with(|c| {
            if let Some(jobs) = c.borrow_mut().as_mut() {
                jobs.push(job);
            }
        });
        Err(DEFERRED.into())
    }
}

impl StakeProofVerifier for Deferring {
    fn verify_bond_create(&self, statement: &[u8], proof: &[u8], context: &TransportBondCreateContext) -> Result<(), String> {
        self.check(statement, proof, Call::Create(context.clone()))
    }
    fn verify_bond_exit(&self, statement: &[u8], proof: &[u8], context: &TransportBondExitContext) -> Result<(), String> {
        self.check(statement, proof, Call::Exit(context.clone()))
    }
    fn verify_attestation(&self, statement: &[u8], proof: &[u8], context: &TransportAttestationContext) -> Result<(), String> {
        self.check(statement, proof, Call::Attestation(context.clone()))
    }
    fn verify_session_registration(&self, statement: &[u8], proof: &[u8], context: &TransportAttestationContext, duty: &[u8; 32]) -> Result<(), String> {
        self.check(statement, proof, Call::Session(context.clone(), *duty))
    }
    fn verify_unbond(&self, statement: &[u8], proof: &[u8], context: &TransportUnbondContext) -> Result<(), String> {
        self.check(statement, proof, Call::Unbond(context.clone()))
    }
    fn enabled(&self) -> bool {
        self.inner.enabled()
    }
    fn relation_params(&self) -> StakeParams {
        self.inner.relation_params()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// Accepts proof `[1]` only; counts real verifications.
    struct Counting(Arc<AtomicUsize>);
    impl StakeProofVerifier for Counting {
        fn verify_bond_create(&self, _: &[u8], proof: &[u8], _: &TransportBondCreateContext) -> Result<(), String> {
            unreachable!("{proof:?}")
        }
        fn verify_bond_exit(&self, _: &[u8], _: &[u8], _: &TransportBondExitContext) -> Result<(), String> {
            unreachable!()
        }
        fn verify_attestation(&self, _: &[u8], proof: &[u8], _: &TransportAttestationContext) -> Result<(), String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            (proof == [1]).then_some(()).ok_or_else(|| "bad proof".into())
        }
    }

    fn context(epoch: u64) -> TransportAttestationContext {
        TransportAttestationContext {
            chain_id: [1; 32],
            protocol_version: 1,
            validation_tag: [2; 32],
            snapshot_anchor: [3; 64],
            epoch,
            checkpoint_id: [4; 64],
            reward_budget: z0_ledger::z0_core::Amount::from_atomic(5),
            eligible_weight: z0_ledger::z0_core::Amount::from_atomic(6),
        }
    }

    #[test]
    fn verification_is_deferred_while_collecting_and_remembered_by_exact_call() {
        let calls = Arc::new(AtomicUsize::new(0));
        let v = Deferring::new(Box::new(Counting(calls.clone())));
        // Outside `collect`: the plain verifier.
        assert!(v.verify_attestation(b"s", &[1], &context(7)).is_ok());
        assert!(v.verify_attestation(b"s", &[2], &context(7)).is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        // Collecting: nothing is verified under the "lock", the call is handed out.
        let (r, jobs) = collect(|| v.verify_attestation(b"s", &[1], &context(7)));
        assert_eq!(r, Err(DEFERRED.to_string()));
        assert_eq!((jobs.len(), calls.load(Ordering::SeqCst)), (1, 2));
        jobs[0].run().unwrap();
        // The next round accepts exactly that call without verifying again ...
        let (r, jobs) = collect(|| v.verify_attestation(b"s", &[1], &context(7)));
        assert!(r.is_ok() && jobs.is_empty());
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        // ... but not the same bytes under another context, nor other bytes.
        let (r, jobs) = collect(|| v.verify_attestation(b"s", &[1], &context(8)));
        assert!(r.is_err() && jobs.len() == 1);
        let (_, jobs) = collect(|| v.verify_attestation(b"s", &[2], &context(7)));
        assert_eq!(jobs[0].run(), Err("bad proof".to_string()));
        let (r, _) = collect(|| v.verify_attestation(b"s", &[2], &context(7)));
        assert_eq!(r, Err(DEFERRED.to_string()), "a failed call is never remembered");
        // Outside `collect` again a remembered call is verified for real ...
        assert!(v.verify_attestation(b"s", &[1], &context(7)).is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 5);
        // ... except inside `with_remembered`, where any other call is still verified at once.
        assert!(with_remembered(|| v.verify_attestation(b"s", &[1], &context(7))).is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 5);
        assert!(with_remembered(|| v.verify_attestation(b"s", &[2], &context(7))).is_err());
        assert!(with_remembered(|| v.verify_attestation(b"s", &[1], &context(9))).is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 7);
        assert!(v.verify_attestation(b"s", &[1], &context(7)).is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 8);
    }
}
