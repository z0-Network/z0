//! The conflicting finality alarm (docs/finality.md section 9).
//!
//! Two checkpoints that conflict can both be justified or final only if keys holding at least
//! a third of the stake signed both sides. The node watches for that in two places:
//!
//! * Vote batches inside any block it is offered, also blocks it refuses (a branch that forks
//!   below its final checkpoint is never connected, so its votes are read here). A link whose
//!   source or target is at or below this node's final slot with another checkpoint id, or
//!   whose target slot is justified here with another id, is counted with this branch's voter
//!   set of its period. Once its verified weight is a quorum, the other side has a justified
//!   checkpoint that conflicts with this node's.
//! * Its own branch: a slot justified with one id and, after a reorganization, with another.
//!
//! Then the node logs it, writes `finality-conflict.json` to its data directory and refuses
//! every further block and template: it follows neither side and keeps its own final
//! checkpoint. The file survives restarts; the operator removes it (docs/deployment.md 5d).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use z0_ledger::finality::{verify_vote, VoteBatch};
use z0_ledger::{Ledger, StakeKind, StakeTx};
use z0_relation::Digest64;

pub const CONFLICT_FILE: &str = "finality-conflict.json";
/// Foreign links followed at once; older ones are dropped first.
const MAX_FOREIGN: usize = 256;

/// What the alarm found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conflict {
    /// `final` (the other side conflicts with this node's final checkpoint) or `justified`
    /// (one slot justified with two ids).
    pub kind: String,
    pub slot: u64,
    pub ours: Option<String>,
    pub theirs: String,
    /// The other side's link and its verified weight against the period's denominator.
    pub source_slot: u64,
    pub target_slot: u64,
    pub weight: u64,
    pub denominator: u64,
    /// This node's tip and final slot when it was raised.
    pub tip_height: u64,
    pub final_slot: Option<u64>,
}

struct Foreign {
    order: u64,
    period: u64,
    counted: HashSet<u32>,
    refused: HashSet<u32>,
    weight: u64,
}

#[derive(Default)]
pub struct ConflictWatch {
    path: PathBuf,
    alarm: Option<Conflict>,
    foreign: HashMap<Digest64, Foreign>,
    justified: BTreeMap<u64, Digest64>,
    order: u64,
}

impl ConflictWatch {
    /// The watch of the node in `dir`, with the alarm it raised before a restart.
    pub fn open(dir: &Path) -> Self {
        let path = dir.join(CONFLICT_FILE);
        let alarm = std::fs::read(&path).ok().map(|b| {
            serde_json::from_slice(&b).unwrap_or_else(|_| Conflict {
                kind: "unreadable".into(),
                slot: 0,
                ours: None,
                theirs: String::new(),
                source_slot: 0,
                target_slot: 0,
                weight: 0,
                denominator: 0,
                tip_height: 0,
                final_slot: None,
            })
        });
        Self { path, alarm, ..Self::default() }
    }

    pub fn alarm(&self) -> Option<&Conflict> {
        self.alarm.as_ref()
    }

    pub fn json(&self) -> Value {
        self.alarm.as_ref().map_or(Value::Null, |c| serde_json::to_value(c).expect("conflict"))
    }

    fn raise(&mut self, c: Conflict) {
        eprintln!(
            "z0d: FINALITY CONFLICT: slot {} is {} here as {} and justified elsewhere as {} (link {} -> {}, weight {} of {}). \
             This node follows neither side any more; see docs/deployment.md 5d.",
            c.slot,
            c.kind,
            c.ours.as_deref().unwrap_or("-"),
            c.theirs,
            c.source_slot,
            c.target_slot,
            c.weight,
            c.denominator
        );
        let tmp = self.path.with_extension("json.tmp");
        let written = std::fs::write(&tmp, serde_json::to_vec_pretty(&c).expect("conflict")).and_then(|_| std::fs::rename(&tmp, &self.path));
        if let Err(e) = written {
            eprintln!("z0d: {} not written: {e}", self.path.display());
        }
        self.alarm = Some(c);
    }

    /// Read the vote batches of an offered block, whatever becomes of the block.
    pub fn watch_votes(&mut self, ledger: &Ledger, stake: &[StakeTx]) {
        if self.alarm.is_some() {
            return;
        }
        let Some(p) = ledger.finality_params().copied() else { return };
        let chain = ledger.params().chain_id;
        let final_slot = ledger.final_slot();
        let at_or_below = |s: u64| final_slot.is_some_and(|f| s <= f);
        for tx in stake.iter().filter(|t| t.kind == StakeKind::VoteBatch) {
            let Some(batch) = VoteBatch::from_bytes(&tx.statement) else { continue };
            let link = batch.link;
            let (source, target) = (ledger.slot_checkpoint_id(link.source_slot), ledger.slot_checkpoint_id(link.target_slot));
            // Only against a checkpoint this node still knows: an unknown slot proves nothing.
            let other_source = at_or_below(link.source_slot) && source.is_some_and(|s| s != link.source_id);
            let other_target = target.is_some_and(|t| t != link.target_id);
            let justified_here = ledger.justified_slots_above(link.target_slot.saturating_sub(1)).first().is_some_and(|(s, _)| *s == link.target_slot);
            let kind = if (other_target && at_or_below(link.target_slot)) || other_source {
                "final"
            } else if other_target && justified_here {
                "justified"
            } else {
                continue;
            };
            let keys = ledger.vote_keys(link.period);
            if keys.is_empty() || p.period_of(p.slot_height(link.target_slot).unwrap_or(0)) != link.period {
                continue;
            }
            let message = link.message(&chain);
            self.order += 1;
            let order = self.order;
            if !self.foreign.contains_key(&message) && self.foreign.len() >= MAX_FOREIGN {
                if let Some(old) = self.foreign.iter().min_by_key(|(_, f)| f.order).map(|(m, _)| *m) {
                    self.foreign.remove(&old);
                }
            }
            let f = self.foreign.entry(message).or_insert_with(|| Foreign { order, period: link.period, counted: HashSet::new(), refused: HashSet::new(), weight: 0 });
            for (index, sig) in &batch.entries {
                let Some(k) = keys.get(*index as usize) else { continue };
                if f.counted.contains(index) || f.refused.contains(index) {
                    continue;
                }
                if verify_vote(&k.public_key, &chain, &link, sig) {
                    f.counted.insert(*index);
                    f.weight = f.weight.saturating_add(k.denomination);
                } else {
                    f.refused.insert(*index);
                }
            }
            let total = ledger.vote_denominator(f.period);
            if p.is_quorum(f.weight, total) {
                let slot = if other_source { link.source_slot } else { link.target_slot };
                let ours = if other_source { source } else { target };
                let c = Conflict {
                    kind: kind.into(),
                    slot,
                    ours: ours.map(hex::encode),
                    theirs: hex::encode(if other_source { link.source_id } else { link.target_id }),
                    source_slot: link.source_slot,
                    target_slot: link.target_slot,
                    weight: f.weight,
                    denominator: total,
                    tip_height: ledger.tip_height(),
                    final_slot,
                };
                self.raise(c);
                return;
            }
        }
    }

    /// After the active branch changed: a slot justified before with another id.
    pub fn watch_branch(&mut self, ledger: &Ledger) {
        if self.alarm.is_some() {
            return;
        }
        let floor = ledger.final_slot().unwrap_or(0);
        self.justified = self.justified.split_off(&floor);
        for (slot, _) in ledger.justified_slots_above(floor) {
            let Some(id) = ledger.slot_checkpoint_id(slot) else { continue };
            match self.justified.insert(slot, id) {
                Some(old) if old != id => {
                    let p = ledger.finality_params().copied();
                    let period = p.map_or(0, |p| p.period_of(slot * p.checkpoint_interval));
                    let c = Conflict {
                        kind: "justified".into(),
                        slot,
                        ours: Some(hex::encode(old)),
                        theirs: hex::encode(id),
                        source_slot: 0,
                        target_slot: slot,
                        weight: 0,
                        denominator: ledger.vote_denominator(period),
                        tip_height: ledger.tip_height(),
                        final_slot: ledger.final_slot(),
                    };
                    self.raise(c);
                    return;
                }
                _ => {}
            }
        }
    }
}
