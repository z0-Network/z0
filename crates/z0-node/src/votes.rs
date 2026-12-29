//! Finality votes on the node (docs/finality.md sections 5 and 10): the vote pool and
//! the node's finality rule.
//!
//! * Vote pool: single votes `(link, key index, signature)`, admitted with
//!   `Ledger::check_vote` against the next block (signature verified once; the ledger caches the
//!   fact, so the block that carries the vote does not verify it again). Deduplicated by
//!   `(link, key index)`; a second, different link of the same key for the same target slot is
//!   refused (`Conflict`), never pooled. Templates merge the pooled votes of each link into one
//!   kind 5 batch (oldest target first), within the per-block limits. The pool is re-checked
//!   after every tip change: mined, expired and re-organized-away votes are dropped.
//! * Relay: a single vote is a kind 5 stake transaction with one entry, so it travels in
//!   the existing `NewStemStake` / `NewStake` messages (`p2p`). Votes use a short Dandelion
//!   embargo (`FAST_EMBARGO_*`): a vote is only useful for about `V` blocks.
//! * Finality rule ([`apply_finality`]): the node finalizes `F_ckpt`, the latest final
//!   checkpoint of the best chain, and nothing else. Depth finalizes nothing: a node that
//!   locked `tip - depth` by itself could never leave a losing branch. Replays apply the same
//!   rule after every block, so a restart reaches the same finalized height.
//! * Reorg data ([`prune_reorg_data`]): without a final checkpoint the node still bounds what
//!   it keeps: undo data for `REORG_HORIZON` blocks, side-branch bodies for the depth hint.

use std::collections::{BTreeMap, HashMap};
use std::ops::Bound;
use std::time::Duration;

use z0_ledger::finality::{VoteBatch, VoteLink, MAX_BLOCK_VOTE_BATCHES, MAX_BLOCK_VOTE_BYTES, VOTE_ENTRY_BYTES, VOTE_HEADER_BYTES};
use z0_ledger::{Ledger, StakeKind, StakeReject, StakeSummary, StakeTx};
use z0_mining::Chain;
use z0_relation::Digest64;

use crate::staking::{stake_id, StakeRefusal};

/// Dandelion embargo of a vote on the stem: 3 s + Exp(mean 2 s), at most 10 s in all.
pub const FAST_EMBARGO_BASE: Duration = Duration::from_secs(3);
pub const FAST_EMBARGO_MEAN_EXTRA: Duration = Duration::from_secs(2);
pub const FAST_EMBARGO_MAX: Duration = Duration::from_secs(10);

/// Active blocks the node can disconnect when no checkpoint is final: 7 days at 30 s. A local
/// memory bound, not finality (`LedgerError::BelowReorgHorizon`).
pub const REORG_HORIZON: u64 = 20_160;

/// Finalize the latest final checkpoint of the best chain; never lower than what is final.
pub fn apply_finality(chain: &mut Chain) {
    let ledger = chain.ledger();
    let target = ledger.checkpoint_final_height().unwrap_or(0).min(ledger.tip_height());
    // target <= tip and > finalized, so `finalize` cannot refuse it short of a bug. Finality is
    // local (it is not a validity rule), so a refusal is logged and the node keeps running.
    if target > ledger.finalized_height() {
        if let Err(e) = chain.finalize(target) {
            eprintln!("z0d: finality not advanced to height {target}: {e}");
        }
    }
}

/// Drop undo data more than `horizon` blocks below the tip and, with `side_depth`, side-branch
/// bodies more than that many blocks below it.
pub fn prune_reorg_data(chain: &mut Chain, horizon: u64, side_depth: Option<u64>) {
    let tip = chain.ledger().tip_height();
    chain.prune(tip.saturating_sub(horizon), side_depth.map_or(0, |d| tip.saturating_sub(d)));
}

struct Entry {
    id: Digest64,
    signature: Vec<u8>,
    embargoed: bool,
}

/// Pool bound (dev value): one hour of votes of about 400 keys.
pub const MAX_POOLED_VOTES: usize = 2400;

#[derive(Default)]
pub struct VotePool {
    links: BTreeMap<(u64, u64, Vec<u8>), (VoteLink, BTreeMap<u32, Entry>)>,
    ids: HashMap<Digest64, ((u64, u64, Vec<u8>), u32)>,
    /// Changes with every admission, prune and embargo change.
    revision: u64,
}

/// The range of the keys of every link with target slot `slot`; the last slot has no next one.
fn slot_keys(slot: u64) -> (Bound<(u64, u64, Vec<u8>)>, Bound<(u64, u64, Vec<u8>)>) {
    let end = slot.checked_add(1).map_or(Bound::Unbounded, |next| Bound::Excluded((next, 0, vec![])));
    (Bound::Included((slot, 0, vec![])), end)
}

fn link_key(l: &VoteLink) -> (u64, u64, Vec<u8>) {
    (l.target_slot, l.source_slot, l.to_bytes().to_vec())
}

impl VotePool {
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// Admit a kind 5 transaction with exactly one entry (a gossiped single vote).
    pub fn admit(&mut self, ledger: &Ledger, tx: &StakeTx) -> Result<(Digest64, StakeSummary), StakeRefusal> {
        if tx.kind != StakeKind::VoteBatch {
            return Err(StakeRefusal::Invalid(StakeReject::StatementDecode));
        }
        let batch = VoteBatch::from_bytes(&tx.statement).ok_or(StakeRefusal::Invalid(StakeReject::StatementDecode))?;
        if batch.entries.len() != 1 || tx.reference_height != 0 || !tx.proof.is_empty() {
            return Err(StakeRefusal::Invalid(StakeReject::StatementDecode));
        }
        let id = stake_id(tx);
        if self.ids.contains_key(&id) {
            return Err(StakeRefusal::Duplicate);
        }
        let (index, signature) = batch.entries[0].clone();
        let key = link_key(&batch.link);
        if self.links.get(&key).is_some_and(|(_, e)| e.contains_key(&index)) {
            return Err(StakeRefusal::Duplicate);
        }
        // The same key with another link of the same target slot: an offence, not pooled.
        let slot = batch.link.target_slot;
        if self.links.range(slot_keys(slot)).any(|(k, (l, e))| *k != key && l.period == batch.link.period && e.contains_key(&index)) {
            return Err(StakeRefusal::Conflict);
        }
        if self.ids.len() >= MAX_POOLED_VOTES {
            return Err(StakeRefusal::PoolFull);
        }
        let weight = ledger.check_vote(&batch).map_err(|r| StakeRefusal::Invalid(StakeReject::Vote(r)))?;
        self.links.entry(key.clone()).or_insert_with(|| (batch.link, BTreeMap::new())).1.insert(index, Entry { id, signature, embargoed: false });
        self.ids.insert(id, (key, index));
        self.revision += 1;
        let summary = StakeSummary {
            kind: StakeKind::VoteBatch,
            nullifiers: vec![],
            vote_nullifier: None,
            exit_tag: None,
            bond_commitment: None,
            epoch: Some(batch.link.period),
            denomination: weight,
            claim_amount: 0,
            fee: 0,
        };
        Ok((id, summary))
    }

    fn entry(&self, id: &Digest64) -> Option<(&VoteLink, u32, &Entry)> {
        let (key, index) = self.ids.get(id)?;
        let (link, entries) = self.links.get(key)?;
        Some((link, *index, entries.get(index)?))
    }

    /// The pooled vote of key `index` for `link`, if any: (id, its single-vote batch).
    pub fn pooled_vote(&self, link: &VoteLink, index: u32) -> Option<(Digest64, VoteBatch)> {
        let (l, entries) = self.links.get(&link_key(link))?;
        let e = entries.get(&index)?;
        Some((e.id, VoteBatch::single(*l, index, e.signature.clone())))
    }

    pub fn contains(&self, id: &Digest64) -> bool {
        self.ids.contains_key(id)
    }

    /// The pooled vote `id` as its single-vote transaction.
    pub fn get(&self, id: &Digest64) -> Option<StakeTx> {
        let (link, index, e) = self.entry(id)?;
        Some(VoteBatch::single(*link, index, e.signature.clone()).to_tx())
    }

    /// As [`Self::get`], without a vote still on the stem.
    pub fn get_fluffed(&self, id: &Digest64) -> Option<StakeTx> {
        self.entry(id).filter(|(_, _, e)| !e.embargoed).and_then(|_| self.get(id))
    }

    pub fn set_embargoed(&mut self, id: &Digest64, on: bool) -> bool {
        let Some((key, index)) = self.ids.get(id).cloned() else { return false };
        match self.links.get_mut(&key).and_then(|(_, e)| e.get_mut(&index)) {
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

    /// Changes whenever the batches a template may take change.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn is_embargoed(&self, id: &Digest64) -> bool {
        self.entry(id).is_some_and(|(_, _, e)| e.embargoed)
    }

    /// Vote batches for the next block: per link (oldest target slot first) one batch of its
    /// released votes, within the per-block byte and batch limits.
    pub fn batches(&self) -> Vec<StakeTx> {
        let mut out = vec![];
        let mut bytes = 0usize;
        for (link, entries) in self.links.values() {
            if out.len() >= MAX_BLOCK_VOTE_BATCHES {
                break;
            }
            let room = MAX_BLOCK_VOTE_BYTES.saturating_sub(bytes + VOTE_HEADER_BYTES) / VOTE_ENTRY_BYTES;
            let chosen: Vec<(u32, Vec<u8>)> = entries.iter().filter(|(_, e)| !e.embargoed).take(room).map(|(i, e)| (*i, e.signature.clone())).collect();
            if chosen.is_empty() {
                continue;
            }
            bytes += VOTE_HEADER_BYTES + chosen.len() * VOTE_ENTRY_BYTES;
            out.push(VoteBatch { link: *link, entries: chosen }.to_tx());
        }
        out
    }

    /// Re-check every vote against the new tip (signatures hit the ledger's cache).
    pub fn prune(&mut self, ledger: &Ledger) {
        let mut drop = vec![];
        for (key, (link, entries)) in &self.links {
            for (index, e) in entries {
                if ledger.check_vote(&VoteBatch::single(*link, *index, e.signature.clone())).is_err() {
                    drop.push((key.clone(), *index, e.id));
                }
            }
        }
        if !drop.is_empty() {
            self.revision += 1;
        }
        for (key, index, id) in drop {
            self.ids.remove(&id);
            if let Some((_, entries)) = self.links.get_mut(&key) {
                entries.remove(&index);
                if entries.is_empty() {
                    self.links.remove(&key);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_keys_of_the_last_slot_have_a_range() {
        let mut links = BTreeMap::new();
        links.insert((u64::MAX - 1, 7, vec![1]), ());
        links.insert((u64::MAX, 0, vec![]), ());
        links.insert((u64::MAX, 9, vec![2]), ());
        assert_eq!(links.range(slot_keys(u64::MAX)).count(), 2);
        assert_eq!(links.range(slot_keys(u64::MAX - 1)).count(), 1);
        assert_eq!(links.range(slot_keys(3)).count(), 0);
    }
}
