//! State commitments: from the activation height (`set_state_commitments`) every block's
//! header commits to the chain state after its parent, so one checked header vouches for the
//! state and, through the history root, for every block before it.
//!
//! The ledger records, for each active height `h` from the activation on, the commitment of
//! the state after block `h - 1` (`commit_at`); the consensus layer folds it into the body root.
//! A block can only be held to the commitment of a parent whose state is known: the tip, an
//! active block, a block that was connected before, or failing that one connected on trial
//! (`state_commitment_by_trial`).

use z0_relation::{ChainId, Digest64};

use crate::history::{HistoryProof, History};
use crate::{hash, BlockId, Ledger, LedgerError};

/// Full state records kept for the newest heights (`chain_state`).
const KEPT_STATES: usize = 1024;
const STRANDED: &str = "the ledger is not on the branch the chain follows; restart the node";

/// The chain state after one block, as a header above it commits to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainState {
    pub height: u64,
    pub id: BlockId,
    pub note_root: Digest64,
    pub note_count: u64,
    pub origin_root: Digest64,
    pub origin_count: u64,
    /// Running digest of the spent nullifiers, and how many there are.
    pub nullifier_acc: Digest64,
    pub nullifier_count: u64,
    pub fees: u128,
    pub issued: u64,
    pub burned: u64,
    pub epoch: u64,
    /// Open staking budgets: (epoch, budget, claimed) in atoms.
    pub open_epochs: Vec<(u64, u64, u64)>,
    pub stake_acc: Digest64,
    pub registry_root: Digest64,
    pub registry_count: u64,
    /// The newest height a payment in the next block may anchor at (`branch_final_height`).
    pub anchor_height: u64,
    /// The checkpoint-final height of this branch (0 without one).
    pub final_height: u64,
    /// Root of the block history over heights 0 to `height` (`history`).
    pub history_root: Digest64,
}

impl ChainState {
    pub fn commitment(&self, chain_id: &ChainId) -> Digest64 {
        let mut open = Vec::with_capacity(self.open_epochs.len() * 24);
        for (e, b, c) in &self.open_epochs {
            open.extend_from_slice(&e.to_be_bytes());
            open.extend_from_slice(&b.to_be_bytes());
            open.extend_from_slice(&c.to_be_bytes());
        }
        hash(
            b"z0.ledger.chain-state.v1",
            &[
                chain_id,
                &self.height.to_be_bytes(),
                &self.id,
                &self.note_root,
                &self.note_count.to_be_bytes(),
                &self.origin_root,
                &self.origin_count.to_be_bytes(),
                &self.nullifier_acc,
                &self.nullifier_count.to_be_bytes(),
                &self.fees.to_be_bytes(),
                &self.issued.to_be_bytes(),
                &self.burned.to_be_bytes(),
                &self.epoch.to_be_bytes(),
                &open,
                &self.stake_acc,
                &self.registry_root,
                &self.registry_count.to_be_bytes(),
                &self.anchor_height.to_be_bytes(),
                &self.final_height.to_be_bytes(),
                &self.history_root,
            ],
        )
    }
}

impl Ledger {
    /// Commit to the chain state in every block from height `from` (at least 1) on. Only
    /// before the first block.
    pub fn set_state_commitments(&mut self, from: u64) -> Result<(), LedgerError> {
        if self.chain.len() != 1 || self.blocks.len() != 1 || from == 0 {
            return Err(LedgerError::RulesLocked);
        }
        self.commit_from = Some(from);
        Ok(())
    }

    pub fn state_commitments_from(&self) -> Option<u64> {
        self.commit_from
    }

    pub(crate) fn committing(&self, height: u64) -> bool {
        self.commit_from.is_some_and(|f| height >= f)
    }

    fn compute_tip_state(&self) -> ChainState {
        let e = self.tip_entry();
        let height = self.tip_height();
        ChainState {
            height,
            id: e.id,
            note_root: e.note_root,
            note_count: e.note_count,
            origin_root: e.origin_root,
            origin_count: e.origin_count,
            nullifier_acc: e.nullifier_acc,
            nullifier_count: self.nullifier_count(),
            fees: e.fees,
            issued: e.supply.cumulative_issued().atomic(),
            burned: e.supply.cumulative_burned().atomic(),
            epoch: e.supply.current_epoch(),
            open_epochs: e.supply.open_epochs().map(|o| (o.epoch(), o.budget().atomic(), o.claimed().atomic())).collect(),
            stake_acc: e.stake_acc,
            registry_root: self.registry.root(),
            registry_count: self.registry.len(),
            anchor_height: self.branch_final_height(height),
            final_height: self.checkpoint_final_height().unwrap_or(0),
            history_root: self.history.root(),
        }
    }

    pub(crate) fn tip_state(&self) -> ChainState {
        match &self.tip_record {
            Some(r) if r.id == self.tip_id() => r.clone(),
            _ => self.compute_tip_state(),
        }
    }

    /// The state after the active block at `height`: the tip, or one of the newest
    /// `KEPT_STATES` heights from the activation on.
    pub fn chain_state(&self, height: u64) -> Option<ChainState> {
        if height == self.tip_height() {
            return Some(self.tip_state());
        }
        let first = self.states.front()?.height;
        self.states.get(usize::try_from(height.checked_sub(first)?).ok()?).filter(|s| s.height == height).cloned()
    }

    /// The commitment the active block at `height` carries: that of the state after its
    /// parent. `None` below the activation height or above the tip.
    pub fn commit_at(&self, height: u64) -> Option<Digest64> {
        if !self.committing(height) || height > self.tip_height() {
            return None;
        }
        if height >= self.base {
            return self.commits.get((height - self.base) as usize).copied();
        }
        let b = self.archive.as_ref()?.commits.get(height).ok()?;
        b.try_into().ok()
    }

    /// The commitment of the state after block `id`, if it is known without connecting
    /// anything: the tip, an active block below it, or a block that was connected before.
    pub fn state_commitment_after(&self, id: &BlockId) -> Option<Digest64> {
        if *id == self.tip_id() {
            return Some(self.tip_state().commitment(&self.params.chain_id));
        }
        let active = self.blocks.get(id).map(|b| b.height).filter(|h| self.block_at(*h) == Some(*id));
        if let Some(h) = active.filter(|h| self.committing(h + 1)) {
            return self.commit_at(h + 1);
        }
        self.side_states.get(id).copied()
    }

    /// As `state_commitment_after`, connecting the branch of a stored block on trial when its
    /// state is not known, and going back to the previous tip. A branch that fails to connect
    /// is refused as by `reorganize_to`. If the way back fails twice the ledger is left
    /// stranded ([`Self::is_stranded`]) and refuses all further work.
    pub fn state_commitment_by_trial(&mut self, id: &BlockId) -> Result<Digest64, LedgerError> {
        if let Some(c) = self.state_commitment_after(id) {
            return Ok(c);
        }
        let old = self.tip_id();
        self.reorganize_to(*id)?;
        let c = self.state_commitment_after(id).ok_or(LedgerError::Internal("no state at the tip"));
        if let Err(first) = self.go_back(old) {
            if let Err(again) = self.go_back(old) {
                eprintln!("z0 ledger: cannot reconnect the previous tip after a trial ({first}, then {again}); stopping");
                self.stranded = true;
                return Err(LedgerError::Internal(STRANDED));
            }
        }
        c
    }

    fn go_back(&mut self, old: BlockId) -> Result<(), LedgerError> {
        #[cfg(test)]
        if self.fail_way_back > 0 {
            self.fail_way_back -= 1;
            return Err(LedgerError::Internal("injected failure"));
        }
        self.reorganize_to(old)
    }

    /// Whether a trial connection left the ledger off the branch the node follows. It then
    /// refuses blocks, reorganizations and finality until it is opened again.
    pub fn is_stranded(&self) -> bool {
        self.stranded
    }

    pub(crate) fn check_stranded(&self) -> Result<(), LedgerError> {
        if self.stranded {
            return Err(LedgerError::Internal(STRANDED));
        }
        Ok(())
    }

    fn history_node(&self, pos: u64) -> Option<Digest64> {
        self.archive.as_ref()?.history.get(pos).ok()?.try_into().ok()
    }

    /// Root of the block history over heights 0 to `leaves - 1` of the active chain.
    pub fn history_root(&self, leaves: u64) -> Option<Digest64> {
        self.history.root_at(leaves, &|p| self.history_node(p))
    }

    /// Path of the active block at `height` to the history root over `leaves` blocks.
    pub fn history_proof(&self, height: u64, leaves: u64) -> Option<HistoryProof> {
        self.history.proof(height, leaves, &|p| self.history_node(p))
    }

    /// Before a block at `height` is published: the state after its parent, if it commits to it.
    pub(crate) fn parent_state_for(&self, height: u64) -> Option<ChainState> {
        self.committing(height).then(|| self.tip_state())
    }

    /// After a block was published on top of the state `parent` (`parent_state_for`).
    pub(crate) fn state_published(&mut self, id: &BlockId, parent: Option<ChainState>) {
        self.history.push(id);
        self.commits.push_back(parent.as_ref().map_or([0; 64], |s| s.commitment(&self.params.chain_id)));
        if let Some(s) = parent {
            self.states.push_back(s);
            if self.states.len() > KEPT_STATES {
                self.states.pop_front();
            }
        }
        self.tip_record = self.committing(self.tip_height() + 1).then(|| self.compute_tip_state());
    }

    /// Before the tip is disconnected: its state, if a block above it would commit to it,
    /// and the history cut back to its parent. Nothing changes on an error.
    pub(crate) fn state_leaving(&mut self) -> Result<Option<ChainState>, LedgerError> {
        let leaving = self.committing(self.tip_height() + 1).then(|| self.tip_state());
        let parent_leaves = self.tip_height();
        let mut history = std::mem::take(&mut self.history);
        let cut = history.truncate(parent_leaves, &|p| self.history_node(p));
        self.history = history;
        cut.ok_or(LedgerError::Internal("block history unreadable"))?;
        Ok(leaving)
    }

    /// After the tip was disconnected (`state_leaving`).
    pub(crate) fn state_left(&mut self, leaving: Option<ChainState>) {
        if let Some(s) = leaving {
            let c = s.commitment(&self.params.chain_id);
            self.side_states.insert(s.id, c);
        }
        self.commits.pop_back();
        let tip = self.tip_id();
        self.tip_record = match self.states.back() {
            Some(s) if s.id == tip => self.states.pop_back(),
            _ => None,
        };
    }

    /// Forget the known states of blocks the ledger no longer holds.
    pub(crate) fn prune_side_states(&mut self) {
        let blocks = &self.blocks;
        self.side_states.retain(|id, _| blocks.contains_key(id));
    }

    pub(crate) fn reset_history(&mut self) {
        self.history = History::new(&self.genesis);
        self.commits = std::collections::VecDeque::from([[0; 64]]);
        self.states.clear();
        self.side_states.clear();
        self.tip_record = None;
    }
}
