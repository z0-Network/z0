//! Node checkpoints: the replayed state, written every [`CHECKPOINT_EVERY`] blocks and after
//! a replay, so that opening replays only the blocks stored after it.
//!
//! File `checkpoint.z0`: magic, the binding (state release and network parameters), the
//! payload length, the payload and its SHA3-512. It is written to a temporary file, synced
//! and renamed over the old one after the block store and the archive files are synced, so
//! the lengths it records are always on disk. Anything that does not match (another state
//! release or network, a bad checksum, a state that fails the ledger's own checks) is ignored
//! and the whole block store is replayed instead.
//!
//! A node takes the parts of a checkpoint under its lock and may write them after releasing
//! it ([`Due`], [`Writer`]); a checkpoint taken earlier never replaces a later one.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sha3::{Digest, Sha3_512};
use z0_ledger::snap::{Reader, Snap};
use z0_ledger::BlockId;
use z0_relation::Digest64;

use crate::params::NetworkParams;
use crate::store::BlockRef;
use crate::witness::LeafParts;

pub const CHECKPOINT_FILE: &str = "checkpoint.z0";
const MAGIC: &[u8; 8] = b"z0ckpt01";
/// Blocks between two checkpoints.
pub const CHECKPOINT_EVERY: u64 = 1000;

pub struct NodeParts {
    /// End of the block store when it was written: replay starts here.
    pub store_end: u64,
    pub last_time: u64,
    /// Archived block refs.
    pub refs: u64,
    pub blocks: Vec<(BlockId, u64, BlockRef)>,
    pub leaves: LeafParts,
    pub chain: Vec<u8>,
}

z0_ledger::snap_struct!(NodeParts { store_end, last_time, refs, blocks, leaves, chain });

/// The release that last changed the chain rules or the stored state. Raise it with either, and
/// the block store is replayed once.
const STATE_RELEASE: &str = "3.0.1";

/// What a checkpoint is bound to: the state's release and the network's parameters.
pub fn binding(params: &NetworkParams) -> Digest64 {
    let mut h = Sha3_512::new();
    h.update(b"z0.node.checkpoint.v1");
    h.update(STATE_RELEASE.as_bytes());
    h.update(serde_json::to_vec(params).unwrap_or_default());
    // compiled forks are rules too; no fork leaves the binding as it was
    let forks = params.payment_forks().unwrap_or_default();
    if !forks.is_empty() {
        h.update(b"payment-forks");
        h.update(serde_json::to_vec(&forks).unwrap_or_default());
    }
    if let Some(a) = params.aggregation_pins().ok().flatten() {
        h.update(b"aggregation");
        h.update(serde_json::to_vec(&a).unwrap_or_default());
    }
    if let Some(l) = params.aux_lock_pins().ok().flatten() {
        h.update(b"aux-lock");
        h.update(serde_json::to_vec(&l).unwrap_or_default());
    }
    let emission = params.emission();
    let registration = params.free_registration_pins().ok().flatten();
    let heights = [params.parent_split_height().ok().flatten(), emission.base_reset.map(|r| r.height), emission.long_claim_window_from, emission.duty_weighted_claims_from];
    if registration.is_some() || heights.iter().any(Option::is_some) {
        h.update(b"compiled-rules");
        h.update(serde_json::to_vec(&(registration, heights)).unwrap_or_default());
    }
    let commit = params.state_commit_height().ok().flatten();
    let weekly = params.finality_params().ok().flatten().and_then(|f| f.weekly_from);
    if commit.is_some() || weekly.is_some() {
        h.update(b"state-commitments-weekly-keys");
        h.update(commit.unwrap_or(0).to_be_bytes());
        h.update(weekly.unwrap_or(0).to_be_bytes());
    }
    h.finalize().into()
}

fn path(dir: &Path) -> PathBuf {
    dir.join(CHECKPOINT_FILE)
}

/// A checkpoint taken and not yet written: the `seq`-th of its node.
pub struct Due {
    pub seq: u64,
    pub dir: PathBuf,
    pub binding: Digest64,
    pub parts: NodeParts,
}

/// Writes the checkpoints of one node in the order they were taken.
#[derive(Default)]
pub struct Writer(Mutex<u64>);

impl Writer {
    /// Write `due` unless a later checkpoint was written already.
    pub fn write(&self, due: Due) -> io::Result<()> {
        let mut last = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if due.seq <= *last {
            return Ok(());
        }
        write(&due.dir, &due.binding, &due.parts)?;
        *last = due.seq;
        Ok(())
    }
}

pub fn write(dir: &Path, binding: &Digest64, parts: &NodeParts) -> io::Result<()> {
    let payload = z0_ledger::snap::encode(parts);
    let mut out = Vec::with_capacity(payload.len() + 160);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(binding);
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend_from_slice(&payload);
    out.extend_from_slice(&Sha3_512::digest(&payload));
    let tmp = dir.join(format!("{CHECKPOINT_FILE}.tmp"));
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(&out)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path(dir))?;
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

/// The checkpoint of `dir`: `Ok(None)` if there is none, an error if it cannot be used.
pub fn read(dir: &Path, binding: &Digest64) -> Result<Option<NodeParts>, String> {
    let bytes = match std::fs::read(path(dir)) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read it: {e}")),
    };
    let r = &mut Reader::new(&bytes);
    if r.bytes(8) != Some(&MAGIC[..]) {
        return Err("not a checkpoint".into());
    }
    if r.bytes(64) != Some(&binding[..]) {
        return Err("written by another build or for other network parameters".into());
    }
    let len = u64::take(r).and_then(|n| usize::try_from(n).ok()).ok_or("truncated")?;
    let payload = r.bytes(len).ok_or("truncated")?;
    if r.bytes(64) != Some(&Sha3_512::digest(payload)[..]) || !r.is_done() {
        return Err("checksum failed".into());
    }
    let parts = NodeParts::take(&mut Reader::new(payload)).ok_or("does not decode")?;
    Ok(Some(parts))
}

pub fn remove(dir: &Path) {
    let _ = std::fs::remove_file(path(dir));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_binding_follows_the_rule_heights() {
        let plain = NetworkParams::dev(1_900_000_000);
        let mut commits = plain.clone();
        commits.state_commitments = Some(5_040);
        let mut weekly = plain.clone();
        weekly.finality = Some(crate::params::FinalityPins::dev(14_400));
        let mut both = weekly.clone();
        both.finality.as_mut().unwrap().weekly_from = Some(30_240);
        let mut split = plain.clone();
        split.parent_split = Some(100);
        let all = [binding(&plain), binding(&commits), binding(&weekly), binding(&both), binding(&split)];
        for (i, a) in all.iter().enumerate() {
            assert!(all[i + 1..].iter().all(|b| b != a), "binding {i} repeats");
        }
        assert_eq!(binding(&plain), binding(&plain.clone()));
    }

    #[test]
    fn a_checkpoint_taken_earlier_never_replaces_a_later_one() {
        let dir = std::env::temp_dir().join(format!("z0-checkpoint-order-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let binding = [7; 64];
        let due = |seq: u64| Due {
            seq,
            dir: dir.clone(),
            binding,
            parts: NodeParts { store_end: seq, last_time: 0, refs: 0, blocks: vec![], leaves: LeafParts { from: 0, heights: vec![], first: 0, leaves: vec![] }, chain: vec![] },
        };
        let writer = Writer::default();
        writer.write(due(2)).unwrap();
        writer.write(due(1)).unwrap();
        assert_eq!(read(&dir, &binding).unwrap().unwrap().store_end, 2);
        writer.write(due(3)).unwrap();
        assert_eq!(read(&dir, &binding).unwrap().unwrap().store_end, 3);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
