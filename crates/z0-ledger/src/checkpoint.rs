//! The ledger's in-memory state for a node checkpoint (`snap`), with the archive lengths it
//! goes with. Restoring checks the state against itself: the frontiers against the tip's roots,
//! the archive lengths against the entries, and the state digest it was written with.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::path::Path;

use z0_core::{Amount, EpochSupplyState};
use z0_relation::{CommitmentFrontier, Digest64, OriginFrontier};

use crate::archived::ArchiveCounts;
use crate::snap::{Reader, Snap};
use crate::{accounts, finality, governance, registry, stake, BlockId, HeightEntry, Ledger, LedgerError, StoredBlock, Undo};

const MAGIC: [u8; 8] = *b"z0ledgr2";

impl Snap for ArchiveCounts {
    fn put(&self, out: &mut Vec<u8>) {
        self.heights.put(out);
        self.leaves.put(out);
        self.nullifiers.put(out);
    }
    fn take(r: &mut Reader<'_>) -> Option<Self> {
        Some(Self { heights: u64::take(r)?, leaves: u64::take(r)?, nullifiers: u64::take(r)? })
    }
}

/// `s`, read under the widest claim window, as a state of `params`. An epoch that `params`
/// has already closed is held as an empty counter there; one with a budget is refused.
fn under(params: &'static z0_core::EmissionParams, s: EpochSupplyState) -> Option<EpochSupplyState> {
    let bare = EpochSupplyState::new_for(params, s.cumulative_issued(), s.cumulative_burned(), s.current_epoch(), &[]).ok()?;
    let mut open = Vec::new();
    for e in s.open_epochs() {
        if bare.epoch_budget(e.epoch()).is_some() {
            open.push(e);
        } else if e.budget() != Amount::ZERO {
            return None;
        }
    }
    EpochSupplyState::new_for(params, s.cumulative_issued(), s.cumulative_burned(), s.current_epoch(), &open).ok()
}

/// Everything a snapshot holds, in its order.
struct State {
    blocks: HashMap<BlockId, StoredBlock>,
    side: BTreeSet<(u64, BlockId)>,
    invalid: HashSet<BlockId>,
    chain: VecDeque<HeightEntry>,
    undo: VecDeque<Undo>,
    finalized: u64,
    reorg_base: u64,
    notes: CommitmentFrontier,
    origins: OriginFrontier,
    nullifiers: HashSet<Digest64>,
    commitments: HashSet<Digest64>,
    stake: stake::StakeState,
    fin: finality::FinalityState,
    accounts: accounts::AccountState,
    registry: registry::RegistryState,
    gov: governance::GovernanceState,
    loose: Vec<BlockId>,
    base: u64,
}

crate::snap_struct!(State { blocks, side, invalid, chain, undo, finalized, reorg_base, notes, origins, nullifiers, commitments, stake, fin, accounts, registry, gov, loose, base });

impl Ledger {
    /// The state for a checkpoint; `None` without a working archive. Make the archive durable
    /// (`sync_archive`) before the checkpoint that holds this is.
    pub fn snapshot(&self) -> Option<Vec<u8>> {
        let a = self.archive.as_ref().filter(|a| a.failed.is_none())?;
        let mut out = MAGIC.to_vec();
        self.state_digest().put(&mut out);
        self.genesis.put(&mut out);
        a.counts().put(&mut out);
        self.blocks.put(&mut out);
        self.side.put(&mut out);
        self.invalid.put(&mut out);
        self.chain.put(&mut out);
        self.undo.put(&mut out);
        self.finalized.put(&mut out);
        self.reorg_base.put(&mut out);
        self.notes.put(&mut out);
        self.origins.put(&mut out);
        self.nullifiers.put(&mut out);
        self.commitments.put(&mut out);
        self.stake.put(&mut out);
        self.fin.put(&mut out);
        self.accounts.put(&mut out);
        self.registry.put(&mut out);
        self.gov.put(&mut out);
        self.loose.put(&mut out);
        self.base.put(&mut out);
        if self.commit_from.is_some() {
            self.commits.put(&mut out);
        }
        Some(out)
    }

    fn swap_state(&mut self, s: &mut State) {
        std::mem::swap(&mut self.blocks, &mut s.blocks);
        std::mem::swap(&mut self.side, &mut s.side);
        std::mem::swap(&mut self.invalid, &mut s.invalid);
        std::mem::swap(&mut self.chain, &mut s.chain);
        std::mem::swap(&mut self.undo, &mut s.undo);
        std::mem::swap(&mut self.finalized, &mut s.finalized);
        std::mem::swap(&mut self.reorg_base, &mut s.reorg_base);
        std::mem::swap(&mut self.notes, &mut s.notes);
        std::mem::swap(&mut self.origins, &mut s.origins);
        std::mem::swap(&mut self.nullifiers, &mut s.nullifiers);
        std::mem::swap(&mut self.commitments, &mut s.commitments);
        std::mem::swap(&mut self.stake, &mut s.stake);
        std::mem::swap(&mut self.fin, &mut s.fin);
        std::mem::swap(&mut self.accounts, &mut s.accounts);
        std::mem::swap(&mut self.registry, &mut s.registry);
        std::mem::swap(&mut self.gov, &mut s.gov);
        std::mem::swap(&mut self.loose, &mut s.loose);
        std::mem::swap(&mut self.base, &mut s.base);
    }

    /// Put back a [`Ledger::snapshot`] on a ledger configured like the one that wrote it and
    /// holding only its genesis, with the archive of `dir` cut back to the snapshot, if the
    /// result passes its own checks and `accept`. Otherwise nothing changes.
    pub fn restore(&mut self, bytes: &[u8], dir: &Path, accept: impl FnOnce(&Ledger) -> bool) -> Result<(), LedgerError> {
        let bad = |what: &'static str| LedgerError::Archive(format!("checkpoint: {what}"));
        if self.chain.len() != 1 || self.base != 0 || self.blocks.len() != 1 || self.archive.is_some() {
            return Err(LedgerError::RulesLocked);
        }
        let r = &mut Reader::new(bytes);
        if r.bytes(8) != Some(&MAGIC[..]) {
            return Err(bad("not a ledger snapshot"));
        }
        let digest = Digest64::take(r).ok_or(bad("truncated"))?;
        if BlockId::take(r) != Some(self.genesis) {
            return Err(bad("another genesis"));
        }
        let counts = ArchiveCounts::take(r).ok_or(bad("truncated"))?;
        let mut state = State::take(r).ok_or(bad("does not decode"))?;
        let commits = match self.commit_from {
            Some(_) if !r.is_done() => VecDeque::<Digest64>::take(r).ok_or(bad("does not decode"))?,
            _ => state.chain.iter().map(|_| [0; 64]).collect(),
        };
        if !r.is_done() {
            return Err(bad("trailing bytes"));
        }
        let emission = self.emission();
        for e in state.chain.iter_mut() {
            e.supply = under(emission, e.supply).ok_or(bad("supply"))?;
        }
        let genesis = self.blocks.get(&self.genesis).map(|b| b.held.is_some());
        if genesis != Some(true) || state.blocks.get(&self.genesis).is_none_or(|b| b.height != 0) {
            return Err(bad("no genesis block"));
        }
        if let Some(g) = self.blocks.remove(&self.genesis) {
            state.blocks.insert(self.genesis, g);
        }
        self.swap_state(&mut state);
        self.commits = commits;
        let checked = self.check_restored(digest, counts, dir).and_then(|_| if accept(self) { Ok(()) } else { Err(bad("refused by the caller")) });
        if checked.is_err() {
            self.swap_state(&mut state);
            if let Some(g) = state.blocks.remove(&self.genesis) {
                self.blocks.insert(self.genesis, g);
            }
            self.archive = None;
            self.reset_history();
        }
        checked
    }

    fn check_restored(&mut self, digest: Digest64, counts: ArchiveCounts, dir: &Path) -> Result<(), LedgerError> {
        let bad = |what: &'static str| LedgerError::Archive(format!("checkpoint: {what}"));
        if self.chain.is_empty() {
            return Err(bad("no tip"));
        }
        let tip = self.tip_height();
        if self.base > self.reorg_base || self.reorg_base > tip || self.undo.len() as u64 != tip - self.reorg_base || self.finalized > tip {
            return Err(bad("heights out of order"));
        }
        if self.undo.front().is_some_and(|u| u.frontiers.is_none()) {
            return Err(bad("oldest undo record without frontiers"));
        }
        let t = self.tip_entry();
        let (n, o) = (self.notes.snapshot(), self.origins.snapshot());
        if (n.root(), n.leaf_count(), o.root(), o.leaf_count()) != (t.note_root, t.note_count, t.origin_root, t.origin_count) {
            return Err(bad("frontiers differ from the tip"));
        }
        if self.blocks.get(&t.id).is_none_or(|b| b.height != tip) {
            return Err(bad("tip block missing"));
        }
        let at_base = self.entry(self.reorg_base).ok_or(bad("no entry at the reorg base"))?.note_count;
        if counts.heights != self.base || counts.leaves != at_base {
            return Err(bad("archive lengths differ from the entries"));
        }
        self.reopen_archive(dir, counts)?;
        if self.state_digest() != digest {
            return Err(bad("state digest differs"));
        }
        if self.commits.len() != self.chain.len() || self.commit_from.is_some_and(|f| self.commits.iter().skip(f.saturating_sub(self.base) as usize).any(|c| *c == [0; 64])) {
            return Err(bad("state commitments differ from the entries"));
        }
        self.reopen_history()?;
        self.tip_record = self.committing(tip + 1).then(|| self.tip_state());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use z0_core::{EmissionParams, EpochStakingBudget};

    #[test]
    fn a_state_before_the_long_claim_window_is_read_back() {
        let main = EmissionParams::main();
        let amount = Amount::from_atomic;
        let (issued, burned) = (amount(5_000_000), amount(1_000));
        let open = [EpochStakingBudget::new(8, amount(700), amount(300)).unwrap(), EpochStakingBudget::new(9, amount(400), Amount::ZERO).unwrap()];
        let written = EpochSupplyState::new_for(main, issued, burned, 9, &open).unwrap();
        // As a snapshot reads it: every epoch of the widest window, the closed ones empty.
        let all: Vec<_> = written.open_epochs().chain((2..8).map(|e| EpochStakingBudget::new(e, Amount::ZERO, Amount::ZERO).unwrap())).collect();
        let read = EpochSupplyState::new_for(EmissionParams::widest_claim_window(), issued, burned, 9, &all).unwrap();
        assert_eq!(under(main, read), Some(written));
        let stray = EpochStakingBudget::new(3, amount(1), Amount::ZERO).unwrap();
        let read = EpochSupplyState::new_for(EmissionParams::widest_claim_window(), issued, burned, 9, &[stray]).unwrap();
        assert_eq!(under(main, read), None, "a budget in an epoch main has closed");
    }
}
