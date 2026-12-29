//! Staking on the node (P4, stage S1): the epoch clock, the stake transaction pool and the
//! node-side admission of bond creations, exits, attestations and equivocation evidence.
//!
//! * **Epoch clock** from heights only (never wall time): epoch `e` is heights
//!   `[e*1440, (e+1)*1440)`; attestations for epoch E are accepted in blocks
//!   `E*1440 + 60 ..= (E+1)*1440 - 1`.
//! * **Stake pool**: admitted stake transactions (full ledger check against the next block,
//!   proofs included), bounded by count and bytes, deduplicated by every key a block could
//!   conflict on (input/bond nullifiers, vote nullifiers, exit tags, bond commitments).
//!   Templates take them in arrival order through `Ledger::select_stake_txs`, which re-checks
//!   them together with the block's payments. The pool is re-checked after every new tip.
//! * **Relay** (P5, `p2p`): stake transactions travel inside the encrypted peer channel as
//!   `NewStake` (fluff, broadcast) and `NewStemStake` (Dandelion stem, one peer). Every hop runs
//!   the same full admission as RPC submissions ([`StakePool::admit`]) and relays only what it
//!   admitted. Attestations, bond creations and exits from this node's RPC start on the stem;
//!   equivocation evidence is fluffed at once (nothing to hide, and it should land fast). While
//!   a transaction is on the stem it is *embargoed*: pooled (so conflicts are refused) but kept
//!   out of block templates, exactly like stem payments.
//!
//! Stake transactions are refused unless the node runs a stake verifier: a z0d built with the
//! `dev-stake-native` feature on a dev network whose network.json sets `dev_stake_native: true`.
//! That verifier reveals the staker's private witness (NOT private); see `z0_ledger::stake`.

use std::collections::HashSet;

use z0_ledger::stake::{ATTESTATION_START_OFFSET, MAX_STAKE_PROOF_BYTES};
use z0_ledger::{Ledger, StakeReject, StakeSummary, StakeTx};
use z0_mining::header::TxDigests;
use z0_relation::Digest64;

/// Epoch length in blocks (D3).
pub use z0_ledger::stake::EPOCH_BLOCKS;

/// Epoch of a block height.
pub const fn epoch_of(height: u64) -> u64 {
    height / EPOCH_BLOCKS
}

/// First height of epoch `epoch`.
pub const fn epoch_start(epoch: u64) -> u64 {
    epoch * EPOCH_BLOCKS
}

/// Heights `(first, last)` of the blocks that may carry attestations for `epoch` (>= 1).
pub const fn attestation_window(epoch: u64) -> (u64, u64) {
    (epoch_start(epoch) + ATTESTATION_START_OFFSET, epoch_start(epoch + 1) - 1)
}

/// Pool bounds (dev values).
#[derive(Clone, Debug)]
pub struct StakePoolLimits {
    pub max_entries: usize,
    pub max_bytes: usize,
    /// Largest proof of a bond, exit, attestation, session or unbond (evidence carries other
    /// signed statements and is bounded by the consensus limit only).
    pub max_proof_bytes: usize,
}

impl Default for StakePoolLimits {
    fn default() -> Self {
        Self { max_entries: 1024, max_bytes: 512 * 1024 * 1024, max_proof_bytes: MAX_STAKE_PROOF_BYTES }
    }
}

impl StakePoolLimits {
    /// With a consensus block byte limit (main, test) the pool holds as many blocks' worth of
    /// bytes as the mempool (`mempool::MEMPOOL_BLOCKS`); without (dev rules) the defaults.
    pub fn for_block_limits(limits: &z0_ledger::BlockLimits) -> Self {
        match limits.max_block_bytes {
            Some(block) => Self { max_bytes: crate::mempool::MEMPOOL_BLOCKS * block, ..Self::default() },
            None => Self::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StakeRefusal {
    /// No stake verifier on this node.
    Disabled,
    Invalid(StakeReject),
    /// Conflicts with a pooled transaction (same nullifier, vote, exit tag or bond).
    Conflict,
    Duplicate,
    PoolFull,
    TooLarge,
    /// The chain kept changing the proof's context while it was verified; resubmit.
    ChainChanged,
}

impl std::fmt::Display for StakeRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disabled => f.write_str("stake transactions are not enabled on this node"),
            Self::Invalid(r) => write!(f, "invalid: {r:?}"),
            Self::Conflict => f.write_str("conflicts with a pending stake transaction"),
            Self::Duplicate => f.write_str("already pending"),
            Self::PoolFull => f.write_str("stake pool full"),
            Self::TooLarge => f.write_str("stake transaction too large"),
            Self::ChainChanged => f.write_str("chain changed during verification; resubmit"),
        }
    }
}

struct Entry {
    id: Digest64,
    tx: StakeTx,
    /// Statement and proof digests, hashed once at admission (block relay reuses them).
    digests: TxDigests,
    keys: Vec<Digest64>,
    /// On the Dandelion stem: kept out of templates until fluffed.
    embargoed: bool,
}

/// Admitted stake transactions, arrival order.
#[derive(Default)]
pub struct StakePool {
    limits: StakePoolLimits,
    entries: Vec<Entry>,
    keys: HashSet<Digest64>,
    bytes: usize,
    /// Changes with every admission, prune and embargo change.
    revision: u64,
}

/// Identity of a stake transaction: SHA3-512 over kind, statement, proof, reference height.
pub fn stake_id(tx: &StakeTx) -> Digest64 {
    use sha3::{Digest, Sha3_512};
    let mut h = Sha3_512::new();
    h.update(b"z0.node.stake-id.v1");
    h.update([tx.kind as u8]);
    h.update((tx.statement.len() as u64).to_be_bytes());
    h.update(&tx.statement);
    h.update((tx.proof.len() as u64).to_be_bytes());
    h.update(&tx.proof);
    h.update(tx.reference_height.to_be_bytes());
    // suite 1 ids are unchanged; another suite is part of the id (as payment ids)
    if tx.proof_suite != z0_ledger::DEFAULT_STAKE_PROOF_SUITE {
        h.update(b"suite");
        h.update(tx.proof_suite.to_be_bytes());
    }
    h.finalize().into()
}

fn tagged(tag: u8, d: &Digest64) -> Digest64 {
    let mut out = *d;
    out[63] ^= tag; // domain-separate key kinds inside one set
    out[62] ^= 0xA5;
    out
}

fn keys(s: &StakeSummary) -> Vec<Digest64> {
    let mut k: Vec<Digest64> = s.nullifiers.clone();
    k.extend(s.vote_nullifier.iter().map(|v| tagged(1, v)));
    // an unbond request names the end tag its exit names again: a separate key, so a pending
    // request never blocks the bond's exit (and two requests of one bond conflict)
    let tag_kind = if s.kind == z0_ledger::StakeKind::Unbond { 4 } else { 2 };
    k.extend(s.exit_tag.iter().map(|t| tagged(tag_kind, t)));
    k.extend(s.bond_commitment.iter().map(|c| tagged(3, c)));
    k
}

impl StakePool {
    pub fn new(limits: StakePoolLimits) -> Self {
        Self { limits, ..Self::default() }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// (id, kind) in arrival order.
    pub fn list(&self) -> Vec<(Digest64, &'static str)> {
        self.entries.iter().map(|e| (e.id, e.tx.kind.name())).collect()
    }

    pub fn contains_nullifier(&self, n: &Digest64) -> bool {
        self.keys.contains(n)
    }

    pub fn contains(&self, id: &Digest64) -> bool {
        self.entries.iter().any(|e| e.id == *id)
    }

    /// The pooled transaction with this id.
    pub fn get(&self, id: &Digest64) -> Option<&StakeTx> {
        self.entries.iter().find(|e| e.id == *id).map(|e| &e.tx)
    }

    /// A pooled transaction that is off the stem: one this node announces and sends on request.
    pub fn get_fluffed(&self, id: &Digest64) -> Option<&StakeTx> {
        self.entries.iter().find(|e| e.id == *id && !e.embargoed).map(|e| &e.tx)
    }

    /// Keep a pooled transaction out of templates while it is on the Dandelion stem (`true`),
    /// or release it. False if it is not pooled.
    pub fn set_embargoed(&mut self, id: &Digest64, on: bool) -> bool {
        match self.entries.iter_mut().find(|e| e.id == *id) {
            Some(e) => {
                if e.embargoed != on {
                    e.embargoed = on;
                    self.revision += 1;
                }
                true
            }
            None => false,
        }
    }

    /// Changes whenever the set of transactions a template may take changes.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// The statement and proof digests of `txs`: from admission for a transaction held here
    /// with the same bytes, hashed otherwise (vote batches are built per template).
    pub fn digests_for(&self, txs: &[StakeTx]) -> Vec<TxDigests> {
        txs.iter()
            .map(|tx| match self.entries.iter().find(|e| e.tx.statement == tx.statement && e.tx.proof == tx.proof) {
                Some(e) => e.digests,
                None => TxDigests::of(&tx.statement, &tx.proof),
            })
            .collect()
    }

    pub fn is_embargoed(&self, id: &Digest64) -> bool {
        self.entries.iter().any(|e| e.id == *id && e.embargoed)
    }

    /// Id, kind, size, reference height and stem state of every entry, arrival order.
    pub fn entries(&self) -> Vec<(Digest64, z0_ledger::StakeKind, usize, u64, bool)> {
        self.entries.iter().map(|e| (e.id, e.tx.kind, e.tx.statement.len() + e.tx.proof.len(), e.tx.reference_height, e.embargoed)).collect()
    }

    /// Every admitted transaction with its statement and proof digests, arrival order.
    pub fn iter(&self) -> impl Iterator<Item = (&StakeTx, &TxDigests)> {
        self.entries.iter().map(|e| (&e.tx, &e.digests))
    }

    /// The checks of the pool alone, before anything is verified for `tx`: its size, whether it
    /// is pooled already, and room for a free registration. Returns its id.
    pub fn check_room(&self, tx: &StakeTx) -> Result<Digest64, StakeRefusal> {
        let size = tx.statement.len() + tx.proof.len();
        let max_proof = if crate::stripped::drops_stake_proof(tx.kind) { self.limits.max_proof_bytes.min(MAX_STAKE_PROOF_BYTES) } else { MAX_STAKE_PROOF_BYTES };
        if tx.proof.len() > max_proof || size > self.limits.max_bytes {
            return Err(StakeRefusal::TooLarge);
        }
        let id = stake_id(tx);
        if self.entries.iter().any(|e| e.id == id) {
            return Err(StakeRefusal::Duplicate);
        }
        if tx.kind == z0_ledger::StakeKind::FreeRegistration
            && (self.full_for(size) || self.entries.iter().filter(|e| e.tx.kind == tx.kind).count() >= MAX_POOL_FREE_REGISTRATIONS)
        {
            return Err(StakeRefusal::PoolFull);
        }
        Ok(id)
    }

    fn full_for(&self, size: usize) -> bool {
        self.entries.len() >= self.limits.max_entries || self.bytes + size > self.limits.max_bytes
    }

    /// Full admission against the ledger tip (proof verified by the ledger's stake verifier).
    pub fn admit(&mut self, ledger: &Ledger, tx: StakeTx, payment_spends: impl Fn(&Digest64) -> bool) -> Result<(Digest64, StakeSummary), StakeRefusal> {
        // Registry updates (kind 7) carry signatures only, free registrations (kind 9) proof of
        // work only: accepted on chains without staking.
        if !ledger.stake_enabled() && !matches!(tx.kind, z0_ledger::StakeKind::RegistryUpdate | z0_ledger::StakeKind::FreeRegistration) {
            return Err(StakeRefusal::Disabled);
        }
        let size = tx.statement.len() + tx.proof.len();
        let id = self.check_room(&tx)?;
        let summary = ledger.precheck_stake_tx(&tx).map_err(StakeRefusal::Invalid)?;
        let k = keys(&summary);
        if k.iter().any(|x| self.keys.contains(x)) || summary.nullifiers.iter().any(&payment_spends) {
            return Err(StakeRefusal::Conflict);
        }
        if self.full_for(size) {
            return Err(StakeRefusal::PoolFull);
        }
        self.keys.extend(k.iter().copied());
        self.bytes += size;
        let digests = TxDigests::of(&tx.statement, &tx.proof);
        self.entries.push(Entry { id, tx, digests, keys: k, embargoed: false });
        self.revision += 1;
        Ok((id, summary))
    }

    /// Stake transactions for the next block, given the nullifiers its payments spend.
    /// Embargoed (stem) transactions are left out: mining one would reveal a stem node.
    pub fn select(&self, ledger: &Ledger, taken: &HashSet<Digest64>) -> Vec<StakeTx> {
        self.select_with(ledger, taken, vec![])
    }

    /// As `select`, followed by `extra` (finality vote batches), all re-checked together.
    pub fn select_with(&self, ledger: &Ledger, taken: &HashSet<Digest64>, extra: Vec<StakeTx>) -> Vec<StakeTx> {
        let mut txs: Vec<StakeTx> = self.entries.iter().filter(|e| !e.embargoed).map(|e| e.tx.clone()).collect();
        txs.extend(extra);
        ledger.select_stake_txs(&txs, taken)
    }

    /// Drop every entry that is no longer valid on top of the (new) tip: mined, conflicting
    /// or out of its window. Proof checks hit the ledger's fact cache.
    pub fn prune(&mut self, ledger: &Ledger) {
        let entries = std::mem::take(&mut self.entries);
        self.keys.clear();
        self.bytes = 0;
        self.revision += 1;
        for e in entries {
            if ledger.precheck_stake_tx(&e.tx).is_ok() && !e.keys.iter().any(|k| self.keys.contains(k)) {
                self.keys.extend(e.keys.iter().copied());
                self.bytes += e.tx.statement.len() + e.tx.proof.len();
                self.entries.push(e);
            }
        }
    }
}

/// Free registrations held at once: a few blocks' worth, so they cannot crowd out stake
/// transactions.
pub const MAX_POOL_FREE_REGISTRATIONS: usize = 64;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier, Mutex};
    use z0_ledger::freereg::{work_value, FreeRegReject, FreeRegistration};
    use z0_ledger::StakeReject;

    const TARGET: u64 = u64::MAX / 4;

    fn registry_node(tag: &str) -> (Arc<Mutex<crate::node::Node>>, std::path::PathBuf) {
        let mut p = crate::NetworkParams::dev(1_700_000_000);
        p.note_version = Some(3);
        p.registry = Some(crate::params::RegistryPins { activation_height: 0, burn: 1_000, max_per_block: 4 });
        p.free_registration = Some(crate::params::FreeRegPins { activation_height: 1, memory_kib: 8, target: TARGET });
        let dir = std::env::temp_dir().join(format!("z0stake-unit-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        (Arc::new(Mutex::new(crate::node::Node::open_with(&dir, p).unwrap().0)), dir)
    }

    /// A registration of the capability `label` against the genesis block whose work holds, or not.
    fn registration(node: &Mutex<crate::node::Node>, label: &str, holds: bool) -> StakeTx {
        let n = node.lock().unwrap();
        let chain = n.chain().ledger().params().chain_id;
        let anchor = n.chain().ledger().block_at(0).unwrap();
        let capability = crate::params::dev_capability_for(chain, label, 3);
        let nonce = (0..).find(|x| (work_value(8, &chain, &anchor, &capability, *x).unwrap() < TARGET) == holds).unwrap();
        FreeRegistration { anchor_height: 0, nonce, capability }.to_stake_tx()
    }

    #[test]
    fn the_work_of_a_free_registration_is_looked_at_last() {
        let (node, dir) = registry_node("order");
        let submit = |tx: &StakeTx| crate::node::submit_stake(&node, tx.clone()).map(|_| ());
        let refused = |r: FreeRegReject| Err(StakeRefusal::Invalid(StakeReject::FreeRegistration(r)));
        let bad = registration(&node, "bad", false);
        assert_eq!(submit(&bad), refused(FreeRegReject::Work));
        // Something else is wrong with it too: the work is not evaluated.
        assert_eq!(submit(&StakeTx { proof: vec![1], ..bad.clone() }), refused(FreeRegReject::Decode));
        assert_eq!(submit(&StakeTx { reference_height: 1, ..bad.clone() }), refused(FreeRegReject::Decode));
        for i in 0..MAX_POOL_FREE_REGISTRATIONS {
            assert_eq!(submit(&registration(&node, &format!("wallet {i}"), true)), Ok(()));
        }
        assert_eq!(submit(&bad), Err(StakeRefusal::PoolFull));
        assert_eq!(submit(&registration(&node, "wallet 0", true)), Err(StakeRefusal::Duplicate));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_work_of_a_free_registration_waits_for_a_verify_slot() {
        let (node, dir) = registry_node("slot");
        let tx = registration(&node, "wallet", true);
        let slots = crate::node::verify_slots();
        let (taken, release) = (Arc::new(Barrier::new(slots + 1)), Arc::new(Barrier::new(slots + 1)));
        let holders: Vec<_> = (0..slots)
            .map(|_| {
                let (taken, release) = (taken.clone(), release.clone());
                std::thread::spawn(move || {
                    crate::node::in_verify_slot(|| {
                        taken.wait();
                        release.wait();
                    })
                })
            })
            .collect();
        taken.wait();
        let admission = {
            let node = node.clone();
            std::thread::spawn(move || crate::node::submit_stake(&node, tx).map(|_| ()))
        };
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!admission.is_finished(), "evaluated without a slot");
        assert!(node.try_lock().is_ok(), "the node is not held while it waits");
        release.wait();
        assert_eq!(admission.join().unwrap(), Ok(()));
        holders.into_iter().for_each(|h| h.join().unwrap());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_pooled_transaction_is_found_by_its_id() {
        let (node, dir) = registry_node("held");
        let tx = registration(&node, "wallet", true);
        let id = stake_id(&tx);
        assert!(!node.lock().unwrap().has_stake(&id));
        crate::node::submit_stake(&node, tx).unwrap();
        assert!(node.lock().unwrap().has_stake(&id));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn epoch_clock_is_height_based() {
        assert_eq!(EPOCH_BLOCKS, 1440);
        assert_eq!((epoch_of(1439), epoch_of(1440)), (0, 1));
        assert_eq!(attestation_window(9), (9 * 1440 + 60, 10 * 1440 - 1));
    }
}
