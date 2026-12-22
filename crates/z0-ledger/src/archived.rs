//! The ledger's per-height data below the reorganization horizon, on disk (`archive`).
//!
//! Active heights below `base` live in the heights column (with an index by block id); the
//! leaves and nullifiers of blocks below `reorg_base` live in their own columns. Memory keeps
//! `chain` from `base` on, and the commitments and nullifiers of the blocks that still have
//! undo data.

use std::borrow::Cow;
use std::io;
use std::path::Path;

use z0_core::{Amount, EpochStakingBudget, EpochSupplyState, STAKING_CLAIM_WINDOW_EPOCHS};
use z0_relation::{Digest64, OriginKindClaim};

use crate::archive::{self, Column, Keyed};
use crate::{BlockId, HeightEntry, Ledger, LedgerError, NewLeaf, Undo};

const OPEN: usize = STAKING_CLAIM_WINDOW_EPOCHS as usize + 1;
const HEIGHT_BYTES: usize = 64 * 5 + 8 * 2 + 16 + 8 * 3 + 1 + OPEN * 24;
const LEAF_BYTES: usize = 64 + 8 + 4 + 1;

/// Lengths of the archive columns: what a checkpoint records.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArchiveCounts {
    pub heights: u64,
    pub leaves: u64,
    pub nullifiers: u64,
}

pub(crate) struct Archived {
    heights: Keyed,
    leaves: Keyed,
    nullifiers: Keyed,
    /// Nodes of the block history below the in-memory part (`history`).
    pub(crate) history: Column,
    /// The state commitment each archived height carries (zero below the activation).
    pub(crate) commits: Column,
    /// Set after a failed write: nothing more is moved to disk.
    pub(crate) failed: Option<String>,
    /// Leaves and nullifiers the ledger counts as archived. A batch that failed part way is
    /// cut off the columns and never counted, so the nullifier count stays the one every node
    /// computes.
    kept: (u64, u64),
    /// Writes of `archive_undo` left before it fails.
    #[cfg(test)]
    pub(crate) fail_after: Option<usize>,
}

impl Archived {
    fn open(dir: &Path) -> io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let mut a = Self {
            heights: Keyed::open(dir, "heights", b"z0.archive.height.v1", HEIGHT_BYTES)?,
            leaves: Keyed::open(dir, "leaves", b"z0.archive.leaf.v1", LEAF_BYTES)?,
            nullifiers: Keyed::open(dir, "nullifiers", b"z0.archive.nullifier.v1", 64)?,
            history: Column::open(&dir.join("history.col"), b"z0.archive.history.v1", 64)?,
            commits: Column::open(&dir.join("commits.col"), b"z0.archive.commit.v1", 64)?,
            failed: None,
            kept: (0, 0),
            #[cfg(test)]
            fail_after: None,
        };
        a.kept = (a.leaves.len(), a.nullifiers.len());
        Ok(a)
    }

    pub(crate) fn counts(&self) -> ArchiveCounts {
        ArchiveCounts { heights: self.heights.len(), leaves: self.kept.0, nullifiers: self.kept.1 }
    }

    fn truncate(&mut self, to: ArchiveCounts) -> io::Result<()> {
        let now = self.counts();
        if now.heights < to.heights || now.leaves < to.leaves || now.nullifiers < to.nullifiers {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "archive shorter than the checkpoint"));
        }
        self.heights.truncate(to.heights)?;
        self.leaves.truncate(to.leaves)?;
        self.nullifiers.truncate(to.nullifiers)?;
        self.kept = (to.leaves, to.nullifiers);
        Ok(())
    }

    #[cfg(test)]
    fn injected_fault(&mut self) -> io::Result<()> {
        match self.fail_after.as_mut() {
            Some(0) => Err(io::Error::other("injected write failure")),
            Some(n) => {
                *n -= 1;
                Ok(())
            }
            None => Ok(()),
        }
    }

    #[cfg(not(test))]
    fn injected_fault(&mut self) -> io::Result<()> {
        Ok(())
    }

    pub(crate) fn sync(&self) -> io::Result<()> {
        self.heights.sync()?;
        self.leaves.sync()?;
        self.nullifiers.sync()?;
        self.history.sync()?;
        self.commits.sync()
    }

    fn push_leaf(&mut self, leaf: &NewLeaf, height: u64) -> io::Result<()> {
        let (c, version, kind) = leaf;
        let mut r = Vec::with_capacity(LEAF_BYTES);
        r.extend_from_slice(c);
        r.extend_from_slice(&height.to_le_bytes());
        r.extend_from_slice(&version.to_le_bytes());
        r.push(matches!(kind, OriginKindClaim::Reward) as u8);
        self.leaves.push(&r).map(|_| ())
    }
}

fn word(b: &[u8], at: &mut usize) -> u64 {
    let v = u64::from_le_bytes(b[*at..*at + 8].try_into().expect("8 bytes"));
    *at += 8;
    v
}

fn digest(b: &[u8], at: &mut usize) -> Digest64 {
    let v = b[*at..*at + 64].try_into().expect("64 bytes");
    *at += 64;
    v
}

fn encode_height(e: &HeightEntry) -> Option<Vec<u8>> {
    let mut r = Vec::with_capacity(HEIGHT_BYTES);
    r.extend_from_slice(&e.id);
    r.extend_from_slice(&e.note_root);
    r.extend_from_slice(&e.note_count.to_le_bytes());
    r.extend_from_slice(&e.origin_root);
    r.extend_from_slice(&e.origin_count.to_le_bytes());
    r.extend_from_slice(&e.nullifier_acc);
    r.extend_from_slice(&e.fees.to_le_bytes());
    r.extend_from_slice(&e.stake_acc);
    r.extend_from_slice(&e.supply.cumulative_issued().atomic().to_le_bytes());
    r.extend_from_slice(&e.supply.cumulative_burned().atomic().to_le_bytes());
    r.extend_from_slice(&e.supply.current_epoch().to_le_bytes());
    let open: Vec<EpochStakingBudget> = e.supply.open_epochs().collect();
    if open.len() > OPEN {
        return None;
    }
    r.push(open.len() as u8);
    for i in 0..OPEN {
        let (epoch, budget, claimed) = open.get(i).map_or((0, 0, 0), |o| (o.epoch(), o.budget().atomic(), o.claimed().atomic()));
        r.extend_from_slice(&epoch.to_le_bytes());
        r.extend_from_slice(&budget.to_le_bytes());
        r.extend_from_slice(&claimed.to_le_bytes());
    }
    Some(r)
}

fn decode_height(b: &[u8], params: &'static z0_core::EmissionParams) -> Option<HeightEntry> {
    let at = &mut 0;
    let id = digest(b, at);
    let note_root = digest(b, at);
    let note_count = word(b, at);
    let origin_root = digest(b, at);
    let origin_count = word(b, at);
    let nullifier_acc = digest(b, at);
    let fees = u128::from_le_bytes(b[*at..*at + 16].try_into().ok()?);
    *at += 16;
    let stake_acc = digest(b, at);
    let (issued, burned, epoch) = (word(b, at), word(b, at), word(b, at));
    let n = b[*at] as usize;
    *at += 1;
    let mut open = Vec::with_capacity(n);
    for i in 0..OPEN {
        let (e, budget, claimed) = (word(b, at), word(b, at), word(b, at));
        if i < n {
            open.push(EpochStakingBudget::new(e, Amount::from_atomic(budget), Amount::from_atomic(claimed)).ok()?);
        }
    }
    let supply = EpochSupplyState::new_for(params, Amount::from_atomic(issued), Amount::from_atomic(burned), epoch, &open).ok()?;
    Some(HeightEntry { id, note_root, note_count, origin_root, origin_count, nullifier_acc, fees, supply, stake_acc })
}

impl Ledger {
    /// Keep the per-height data of blocks below the reorganization horizon in `dir` instead of
    /// memory (see the module docs of `archived`). Only on a fresh ledger, after the genesis
    /// is set: the archive files there are cleared and rebuilt by the blocks that follow.
    pub fn set_archive(&mut self, dir: &Path) -> Result<(), LedgerError> {
        if self.chain.len() != 1 || self.base != 0 || self.archive.is_some() {
            return Err(LedgerError::RulesLocked);
        }
        let io = |e: io::Error| LedgerError::Archive(e.to_string());
        archive::clear(dir).map_err(io)?;
        let mut a = Archived::open(dir).map_err(io)?;
        let version = self.params.protocol_version;
        for c in &self.genesis_body().reward_outputs {
            a.push_leaf(&(*c, version, OriginKindClaim::Ordinary), 0).map_err(io)?;
        }
        a.kept = (a.leaves.len(), a.nullifiers.len());
        self.archive = Some(Box::new(a));
        Ok(())
    }

    /// Open the archive of `dir` cut back to `counts` (a checkpoint's), without clearing it.
    pub(crate) fn reopen_archive(&mut self, dir: &Path, counts: ArchiveCounts) -> Result<(), LedgerError> {
        let io = |e: io::Error| LedgerError::Archive(e.to_string());
        let mut a = Archived::open(dir).map_err(io)?;
        a.truncate(counts).map_err(io)?;
        self.archive = Some(Box::new(a));
        Ok(())
    }

    pub fn archive_counts(&self) -> Option<ArchiveCounts> {
        self.archive.as_ref().map(|a| a.counts())
    }

    /// Make the archive durable (before a checkpoint records its lengths).
    pub fn sync_archive(&self) -> Result<(), LedgerError> {
        match &self.archive {
            Some(a) => a.sync().map_err(|e| LedgerError::Archive(e.to_string())),
            None => Ok(()),
        }
    }

    /// Lowest height whose entry is in memory; the ones below are in the archive.
    pub fn archive_base(&self) -> u64 {
        self.base
    }

    /// The active entry at `height`, from memory or the archive.
    pub(crate) fn entry(&self, height: u64) -> Option<Cow<'_, HeightEntry>> {
        if height >= self.base {
            return self.chain.get(usize::try_from(height - self.base).ok()?).map(Cow::Borrowed);
        }
        let a = self.archive.as_ref()?;
        let b = a.heights.get(height).ok()?;
        decode_height(&b, self.emission()).map(Cow::Owned)
    }

    pub(crate) fn tip_entry(&self) -> &HeightEntry {
        self.chain.back().expect("the chain holds its tip")
    }

    /// Height of an active block whose entry is in the archive.
    pub fn archived_height_of(&self, id: &BlockId) -> Option<u64> {
        self.archive.as_ref()?.heights.find(id).ok().flatten()
    }

    /// Note-tree leaves in the archive (every leaf of the blocks at or below `reorg_base`).
    pub fn archived_leaves(&self) -> u64 {
        self.archive.as_ref().map_or(0, |a| a.kept.0)
    }

    /// Archived leaf `index`: (commitment, height, creation protocol version, origin kind).
    pub fn archived_leaf(&self, index: u64) -> Option<(Digest64, u64, u32, OriginKindClaim)> {
        let a = self.archive.as_ref().filter(|a| index < a.kept.0)?;
        let b = a.leaves.get(index).ok()?;
        let at = &mut 0;
        let c = digest(&b, at);
        let height = word(&b, at);
        let version = u32::from_le_bytes(b[72..76].try_into().ok()?);
        let kind = if b[76] == 1 { OriginKindClaim::Reward } else { OriginKindClaim::Ordinary };
        Some((c, height, version, kind))
    }

    /// Leaf index of an archived commitment.
    pub fn find_archived_commitment(&self, c: &Digest64) -> Option<u64> {
        let a = self.archive.as_ref()?;
        a.leaves.find(c).ok().flatten().filter(|i| *i < a.kept.0)
    }

    /// Whether `c` is a leaf of the active branch; an archive that cannot be read is an error.
    pub(crate) fn committed(&self, c: &Digest64) -> Result<bool, LedgerError> {
        if self.commitments.contains(c) {
            return Ok(true);
        }
        match &self.archive {
            Some(a) => a.leaves.find(c).map(|f| f.is_some()).map_err(|e| LedgerError::Archive(e.to_string())),
            None => Ok(false),
        }
    }

    pub(crate) fn spent(&self, n: &Digest64) -> Result<bool, LedgerError> {
        if self.nullifiers.contains(n) {
            return Ok(true);
        }
        match &self.archive {
            Some(a) => a.nullifiers.find(n).map(|f| f.is_some()).map_err(|e| LedgerError::Archive(e.to_string())),
            None => Ok(false),
        }
    }

    pub(crate) fn nullifier_count(&self) -> u64 {
        self.nullifiers.len() as u64 + self.archive.as_ref().map_or(0, |a| a.kept.1)
    }

    /// Move the leaves and nullifiers of undo records that are being dropped (oldest first,
    /// the first one at `height`) to the archive. Returns whether they were moved: if not,
    /// they stay in the in-memory sets.
    pub(crate) fn archive_undo(&mut self, records: &[Undo], height: u64) -> bool {
        let Some(a) = self.archive.as_mut().filter(|a| a.failed.is_none()) else { return false };
        let moved = (|| -> io::Result<()> {
            for (i, u) in records.iter().enumerate() {
                for leaf in &u.created {
                    a.injected_fault()?;
                    a.push_leaf(leaf, height + i as u64)?;
                }
                for n in &u.nullifiers {
                    a.injected_fault()?;
                    a.nullifiers.push(n)?;
                }
            }
            Ok(())
        })();
        if let Err(e) = moved {
            eprintln!("z0 ledger: archive write failed, keeping recent data in memory: {e}");
            a.failed = Some(e.to_string());
            let (leaves, nullifiers) = a.kept;
            if let Err(e) = a.leaves.truncate(leaves).and_then(|_| a.nullifiers.truncate(nullifiers)) {
                eprintln!("z0 ledger: archive not cut back after the failed write: {e}");
            }
            return false;
        }
        a.kept = (a.leaves.len(), a.nullifiers.len());
        for u in records {
            for (c, _, _) in &u.created {
                self.commitments.remove(c);
            }
            for n in &u.nullifiers {
                self.nullifiers.remove(n);
            }
        }
        true
    }

    /// Move active entries below the anchor and payment windows of `reorg_base` to the archive,
    /// with the blocks and side blocks below them.
    pub(crate) fn archive_heights(&mut self) {
        let keep = self.params.anchor_window.max(self.params.payment_window) + 1;
        let target = self.reorg_base.saturating_sub(keep).min(self.tip_height());
        if target <= self.base {
            return;
        }
        let Some(a) = self.archive.as_mut().filter(|a| a.failed.is_none()) else { return };
        let n = (target - self.base) as usize;
        let mut moved = 0;
        for (e, commit) in self.chain.iter().zip(&self.commits).take(n) {
            let written = encode_height(e)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "too many open staking epochs"))
                .and_then(|r| a.heights.push(&r))
                .and_then(|_| a.commits.push(commit));
            if let Err(e) = written {
                eprintln!("z0 ledger: archive write failed, keeping recent data in memory: {e}");
                a.failed = Some(e.to_string());
                break;
            }
            moved += 1;
        }
        if moved == 0 {
            return;
        }
        for e in self.chain.drain(..moved) {
            if e.id != self.genesis {
                self.blocks.remove(&e.id);
            }
        }
        self.commits.drain(..moved);
        self.base += moved as u64;
        self.archive_history();
        let above = self.side.split_off(&(self.base, [0; 64]));
        for (_, id) in std::mem::replace(&mut self.side, above) {
            if id != self.genesis {
                self.blocks.remove(&id);
            }
        }
        if self.chain.capacity() > 2 * self.chain.len() + 64 {
            self.chain.shrink_to_fit();
        }
        self.prune_side_states();
    }

    /// Move the history nodes of the archived heights to the archive.
    fn archive_history(&mut self) {
        let Some(a) = self.archive.as_mut().filter(|a| a.failed.is_none()) else { return };
        let size = crate::history::mmr_size(self.base);
        if size <= self.history.offset {
            return;
        }
        let n = (size - self.history.offset) as usize;
        let written = (|| -> io::Result<()> {
            if a.history.len() != self.history.offset {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "history column out of step"));
            }
            for node in &self.history.nodes[..n] {
                a.history.push(node)?;
            }
            Ok(())
        })();
        match written {
            Ok(()) => drop(self.history.take_below(self.base)),
            Err(e) => {
                eprintln!("z0 ledger: archive write failed, keeping recent data in memory: {e}");
                a.failed = Some(e.to_string());
            }
        }
    }

    /// After a checkpoint is restored: the archived commitments cut back to the archived
    /// heights, and the block history rebuilt from the archive and the active entries.
    pub(crate) fn reopen_history(&mut self) -> Result<(), LedgerError> {
        let bad = |what: &str| LedgerError::Archive(format!("checkpoint: {what}"));
        let io = |e: io::Error| LedgerError::Archive(e.to_string());
        let base = self.base;
        let from = self.commit_from;
        let a = self.archive.as_mut().ok_or(bad("no archive"))?;
        if a.commits.len() > base {
            a.commits.truncate(base).map_err(io)?;
        }
        if a.commits.len() < base {
            if from.is_some_and(|f| f < base) {
                return Err(bad("state commitments missing from the archive"));
            }
            while a.commits.len() < base {
                a.commits.push(&[0; 64]).map_err(io)?;
            }
        }
        let size = crate::history::mmr_size(base);
        if a.history.len() >= size {
            a.history.truncate(size).map_err(io)?;
        } else {
            a.history.truncate(0).map_err(io)?;
            let mut h = crate::history::History::default();
            for height in 0..base {
                let id = self.entry(height).ok_or(bad("archived height unreadable"))?.id;
                h.push(&id);
                if h.nodes.len() >= 1 << 16 || height + 1 == base {
                    let a = self.archive.as_mut().expect("opened above");
                    for node in h.take_below(height + 1) {
                        a.history.push(&node).map_err(io)?;
                    }
                }
            }
        }
        let stored = |p: u64| -> Option<Digest64> { self.archive.as_ref()?.history.get(p).ok()?.try_into().ok() };
        let peaks = crate::history::peak_nodes(base).into_iter().map(stored).collect::<Option<Vec<_>>>().ok_or(bad("history unreadable"))?;
        let mut history = crate::history::History::resume(base, peaks);
        for e in &self.chain {
            history.push(&e.id);
        }
        self.history = history;
        Ok(())
    }

    pub(crate) fn archive_cache_bytes(&self) -> usize {
        self.archive.as_ref().map_or(0, |a| a.heights.cache_bytes() + a.leaves.cache_bytes() + a.nullifiers.cache_bytes())
    }
}
