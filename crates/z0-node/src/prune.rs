//! Proof pruning: old blocks of the block store are rewritten in digest form
//! (`crate::stripped`), which keeps their ids, body roots and statements and drops their
//! payment and stake proofs.
//!
//! A block is pruned once it is [`Node::prune_depth`] blocks below the tip and at or below the
//! ledger's reorg base, so no reorganization this node can still make needs it whole. Without
//! [`Node::prunes_past_checkpoint`] it must also be at or below the assume-valid checkpoint, the
//! height up to which a new node takes blocks in digest form. With it (z0d's default) the node
//! keeps undo data for only `prune_depth` blocks when that is less than the reorg horizon
//! ([`Node::reorg_horizon`]): it cannot follow a deeper reorganization, which it counts as
//! beyond its horizon, and takes the chain again from peers once restarted from a snapshot.
//! A node started with `--archive` prunes nothing; on a store pruned before it says from which
//! height it is whole ([`highest_dropped`]).
//!
//! The store is walked in file order from a cursor. Each batch of rewrites is first written to
//! the journal `blocks.z0.prune` (cursor, then every new payload and check, then a SHA3-512 of
//! it all) and synced, then applied to the store and synced, then the journal is emptied. On
//! open a complete journal is applied again ([`recover`]); a torn one never reached the store,
//! and one whose records are not in the store (a store replaced since) is dropped.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sha3::{Digest, Sha3_512};

use crate::node::{assumed_valid, checkpoint_height, lock_node, Node};
use crate::store::{self, KIND_BLOCK, KIND_STRIPPED, PRUNE_JOURNAL};

const MAGIC: &[u8; 16] = b"z0.prune.v1\0\0\0\0\0";
/// Records looked at per batch; the node lock is taken once per batch.
const BATCH: usize = 256;

/// One record rewritten in digest form.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Rewrite {
    /// Offset of the record's length field.
    at: u64,
    /// Its payload length, unchanged.
    slot: u64,
    payload: Vec<u8>,
    check: [u8; 64],
}

/// What a pass did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pruned {
    pub records: usize,
    /// Payload bytes no longer used.
    pub freed: u64,
}

/// The least depth z0d takes, and its default: one day of 30 s blocks.
pub const MIN_DEPTH: u64 = 2_880;

/// The default depth: two weeks of blocks at `block_seconds`, never less than the reorg horizon.
pub fn default_depth(block_seconds: u64) -> u64 {
    (14 * 86_400 / block_seconds.max(1)).max(crate::votes::REORG_HORIZON)
}

fn journal_path(store: &Path) -> PathBuf {
    store.with_file_name(PRUNE_JOURNAL)
}

#[cfg(feature = "test-hooks")]
thread_local! {
    static FLOOR: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// TEST HOOK (feature `test-hooks`, never in z0d): run `f` on this thread as if the reorg
/// base and the checkpoint were both `floor`.
#[cfg(feature = "test-hooks")]
pub fn with_floor<T>(floor: u64, f: impl FnOnce() -> T) -> T {
    FLOOR.with(|c| c.set(Some(floor)));
    let out = f();
    FLOOR.with(|c| c.set(None));
    out
}

/// The two heights at or below which proofs may go, best chain and side branches, or `None`
/// on an archive node.
pub fn limits(node: &Node) -> Option<(u64, u64)> {
    let depth = node.prune_depth()?;
    let ledger = node.chain().ledger();
    let tip = ledger.tip_height();
    let checkpoint = checkpoint_height().min(tip);
    let assumed = match ledger.block_at(checkpoint) {
        Some(id) if checkpoint > 0 && assumed_valid(checkpoint, &id) => checkpoint,
        _ => 0,
    };
    let base = ledger.reorg_base();
    #[cfg(feature = "test-hooks")]
    let (base, assumed) = FLOOR.with(std::cell::Cell::get).map_or((base, assumed), |f| (f, f));
    Some(bounds(tip, depth, base, assumed, node.prunes_past_checkpoint()))
}

/// [`limits`] from the heights: the tip, the depth, the reorg base and the assume-valid
/// checkpoint (0 if the chain does not hold it).
fn bounds(tip: u64, depth: u64, base: u64, assumed: u64, past_checkpoint: bool) -> (u64, u64) {
    let deep = tip.saturating_sub(depth).min(base);
    if past_checkpoint {
        (deep, deep)
    } else {
        (deep.min(assumed), deep.min(assumed))
    }
}

fn encode(cursor: u64, rewrites: &[Rewrite]) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&cursor.to_be_bytes());
    out.extend_from_slice(&(rewrites.len() as u32).to_be_bytes());
    for r in rewrites {
        out.extend_from_slice(&r.at.to_be_bytes());
        out.extend_from_slice(&r.slot.to_be_bytes());
        out.extend_from_slice(&(r.payload.len() as u64).to_be_bytes());
        out.extend_from_slice(&r.payload);
        out.extend_from_slice(&r.check);
    }
    let check: [u8; 64] = Sha3_512::digest(&out).into();
    out.extend_from_slice(&check);
    out
}

fn decode(bytes: &[u8]) -> Option<(u64, Vec<Rewrite>)> {
    let (body, check) = bytes.split_at_checked(bytes.len().checked_sub(64)?)?;
    if Sha3_512::digest(body)[..] != *check || !body.starts_with(MAGIC) {
        return None;
    }
    let mut at = MAGIC.len();
    let mut take = |n: usize| {
        let s = body.get(at..at.checked_add(n)?)?;
        at += n;
        Some(s)
    };
    let word = |s: &[u8]| u64::from_be_bytes(s.try_into().expect("8 bytes"));
    let cursor = word(take(8)?);
    let count = u32::from_be_bytes(take(4)?.try_into().ok()?);
    let mut rewrites = Vec::new();
    for _ in 0..count {
        let (at, slot) = (word(take(8)?), word(take(8)?));
        let len = usize::try_from(word(take(8)?)).ok()?;
        let payload = take(len)?.to_vec();
        let check = take(64)?.try_into().ok()?;
        rewrites.push(Rewrite { at, slot, payload, check });
    }
    Some((cursor, rewrites))
}

/// The cursor and the rewrites of the journal next to the store at `path` (empty if there is
/// none or it is torn).
fn read_journal(path: &Path) -> io::Result<(u64, Vec<Rewrite>)> {
    let mut bytes = Vec::new();
    match File::open(journal_path(path)) {
        Ok(mut f) => f.read_to_end(&mut bytes)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((0, vec![])),
        Err(e) => return Err(e),
    };
    Ok(decode(&bytes).unwrap_or((0, vec![])))
}

fn write_journal(path: &Path, cursor: u64, rewrites: &[Rewrite]) -> io::Result<()> {
    let journal = journal_path(path);
    let (mut f, created) = match OpenOptions::new().write(true).create_new(true).open(&journal) {
        Ok(f) => (f, true),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (OpenOptions::new().write(true).open(&journal)?, false),
        Err(e) => return Err(e),
    };
    let bytes = encode(cursor, rewrites);
    f.write_all(&bytes)?;
    f.set_len(bytes.len() as u64)?;
    f.sync_data()?;
    // A new journal survives a crash only with its directory entry.
    if created {
        sync_dir(&journal)?;
    }
    Ok(())
}

fn sync_dir(file: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let dir = file.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
        File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = file;
    Ok(())
}

fn apply(store: &File, rewrites: &[Rewrite]) -> io::Result<()> {
    for r in rewrites {
        store::overwrite(store, r.at, r.slot, &r.payload, &r.check)?;
    }
    store.sync_data()
}

/// Finish the rewrites of an interrupted pass on the store at `path`, if every record they
/// name is still there; otherwise the journal belongs to a store since replaced and is dropped.
/// Opening the store calls it first.
pub fn recover(path: &Path) -> io::Result<()> {
    finish(path, apply).map(|_| ())
}

/// Finish the rewrites the journal still holds, through `rewrite`, and return the cursor to
/// go on from. A pass never goes on behind rewrites it has not finished.
fn finish(path: &Path, rewrite: impl FnOnce(&File, &[Rewrite]) -> io::Result<()>) -> io::Result<u64> {
    let (cursor, rewrites) = read_journal(path)?;
    if rewrites.is_empty() {
        return Ok(cursor);
    }
    let store = OpenOptions::new().read(true).write(true).open(path)?;
    if !rewrites.iter().all(|r| store::is_rewrite_of(&store, r.at, r.slot, &r.payload)) {
        eprintln!("z0d: prune journal does not match the block store; dropped");
        write_journal(path, 0, &[])?;
        return Ok(0);
    }
    rewrite(&store, &rewrites)?;
    write_journal(path, cursor, &[])?;
    Ok(cursor)
}

/// The highest best-chain block held without its proofs, looked for from the tip down: an
/// archive node may run on a store that was pruned, or synced in digest form, before.
pub fn highest_dropped(node: &Mutex<Node>) -> io::Result<Option<u64>> {
    let (mut top, reader) = {
        let n = lock_node(node);
        (n.height(), n.block_reader())
    };
    while top > 0 {
        let low = top.saturating_sub(BATCH as u64 - 1).max(1);
        let refs: Vec<_> = {
            let n = lock_node(node);
            (low..=top).rev().filter_map(|h| n.best_ref_at(h).map(|(_, r)| (h, r))).collect()
        };
        for (h, r) in refs {
            if reader.read_head(r)?.2 {
                return Ok(Some(h));
            }
        }
        top = low - 1;
    }
    Ok(None)
}

/// Give back the unused bytes of every record already in digest form: a store copied without
/// its holes holds them again. Returns the bytes the file system gave back.
pub fn reclaim(node: &Mutex<Node>) -> io::Result<u64> {
    let (path, size) = {
        let n = lock_node(&node);
        (n.store_path(), n.store_end())
    };
    let file = OpenOptions::new().read(true).write(true).open(&path)?;
    let before = store::allocated(&file)?;
    let mut at = store::MAGIC.len() as u64;
    while let Some((kind, _, whole)) = store::read_head(&file, at, size) {
        if kind == KIND_STRIPPED {
            store::reclaim(&file, at, size);
        }
        at += whole;
    }
    file.sync_data()?;
    Ok(before.saturating_sub(store::allocated(&file)?))
}

/// Prune what the limits allow, a batch at a time, without holding the node lock while
/// records are read, hashed or written.
pub fn run(node: &Mutex<Node>) -> io::Result<Pruned> {
    let (path, reader) = {
        let n = lock_node(&node);
        if n.prune_depth().is_none() {
            return Ok(Pruned::default());
        }
        (n.store_path(), n.block_reader())
    };
    let mut cursor = finish(&path, |store, rewrites| {
        let offsets: Vec<u64> = rewrites.iter().map(|r| r.at + 8).collect();
        reader.rewriting(&offsets, || apply(store, rewrites))
    })?;
    let file = File::open(&path)?;
    let store = OpenOptions::new().write(true).open(&path)?;
    // A cursor left behind by a store cut short since is no record start: walk from the top.
    let size = lock_node(&node).store_end();
    if cursor < size && !store::is_record(&file, cursor, size) {
        cursor = 0;
    }
    let mut done = Pruned::default();
    loop {
        let size = lock_node(&node).store_end();
        cursor = cursor.max(store::MAGIC.len() as u64).min(size);
        let mut heads = Vec::new();
        let mut at = cursor;
        while heads.len() < BATCH {
            let Some((kind, height, whole)) = store::read_head(&file, at, size) else { break };
            heads.push((at, kind, height, whole));
            at += whole;
        }
        if heads.is_empty() {
            return Ok(done);
        }
        let (limits, best): (Option<(u64, u64)>, Vec<Option<u64>>) = {
            let n = lock_node(&node);
            (limits(&n), heads.iter().map(|h| n.best_ref_at(h.2).map(|(_, r)| r.offset)).collect())
        };
        let Some((main, side)) = limits else { return Ok(done) };
        let mut rewrites = Vec::new();
        let mut next = cursor;
        let mut stop = false;
        for (&(at, kind, height, whole), best) in heads.iter().zip(best) {
            let limit = if best == Some(at + 8) { main } else { side };
            if height > limit {
                stop = true;
                break;
            }
            if kind == KIND_BLOCK {
                if let Some((slot, payload, check)) = store::strip_record(&file, at, size) {
                    rewrites.push(Rewrite { at, slot, payload, check });
                }
            }
            next = at + whole;
        }
        if next == cursor {
            return Ok(done);
        }
        if !rewrites.is_empty() {
            write_journal(&path, next, &rewrites)?;
            let offsets: Vec<u64> = rewrites.iter().map(|r| r.at + 8).collect();
            reader.rewriting(&offsets, || apply(&store, &rewrites))?;
            done.records += rewrites.len();
            done.freed += rewrites.iter().map(|r| r.slot - r.payload.len() as u64).sum::<u64>();
        }
        write_journal(&path, next, &[])?;
        cursor = next;
        if stop {
            return Ok(done);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{BlockStore, StoredBlock};
    use z0_mining::header::ChildHeader;

    fn block(n: u8, proof: usize) -> StoredBlock {
        let header = ChildHeader { version: 2, family: 1, parent: [n; 64], height: n.into(), body_root: [n; 64], time: n.into(), target: [0xFF; 32] };
        let body = z0_ledger::BlockBody {
            header_commitment: [n; 64],
            reward_outputs: vec![[n; 64]],
            payments: vec![z0_ledger::PaymentTx::new(vec![n; 3], vec![n; proof], 1)],
            reward_openings: vec![],
            aggregate: None,
        };
        StoredBlock { header: header.to_bytes().to_vec(), seal: vec![n ^ 0xFF; 7], body: z0_ledger::encode_block_body(&body, &[]) }
    }

    #[test]
    fn an_interrupted_rewrite_is_finished_when_the_store_opens() {
        let dir = std::env::temp_dir().join(format!("z0prune-recover-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("blocks.z0");
        let (mut store, _, _) = BlockStore::open(&path).unwrap();
        let ra = store.append(&block(1, 100_000)).unwrap();
        store.append(&block(2, 10)).unwrap();
        drop(store);
        let file = File::open(&path).unwrap();
        let (slot, payload, check) = store::strip_record(&file, ra.offset - 8, file.metadata().unwrap().len()).unwrap();
        write_journal(&path, 777, &[Rewrite { at: ra.offset - 8, slot, payload: payload.clone(), check }]).unwrap();
        // The crash came after the new payload, before its check: damage before the last record.
        store::overwrite(&OpenOptions::new().write(true).open(&path).unwrap(), ra.offset - 8, slot, &payload, &[0; 64]).unwrap();
        let (store, blocks, truncated) = BlockStore::open(&path).unwrap();
        assert!(!truncated && blocks.len() == 2);
        assert!(store.reader().read_loaded(ra).unwrap().stripped);
        assert_eq!(blocks[1], block(2, 10));
        assert_eq!(read_journal(&path).unwrap(), (777, vec![]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_pass_finishes_the_rewrites_an_earlier_pass_left() {
        let dir = std::env::temp_dir().join(format!("z0prune-finish-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("blocks.z0");
        let (mut store, _, _) = BlockStore::open(&path).unwrap();
        let ra = store.append(&block(1, 100_000)).unwrap();
        store.append(&block(2, 10)).unwrap();
        let reader = store.reader();
        let file = File::open(&path).unwrap();
        let size = file.metadata().unwrap().len();
        let (slot, payload, check) = store::strip_record(&file, ra.offset - 8, size).unwrap();
        write_journal(&path, ra.offset - 8 + 1, &[Rewrite { at: ra.offset - 8, slot, payload: payload.clone(), check }]).unwrap();
        // The write failed after the new payload, before its check; the node kept running.
        store::overwrite(&OpenOptions::new().write(true).open(&path).unwrap(), ra.offset - 8, slot, &payload, &[0; 64]).unwrap();
        assert!(reader.read_loaded(ra).is_err(), "damaged until the rewrite is finished");
        // A failure again leaves the journal as it is; then the pass finishes the rewrite.
        assert!(finish(&path, |_, _| Err(io::Error::other("disk"))).is_err());
        assert_eq!(read_journal(&path).unwrap().1.len(), 1);
        assert_eq!(finish(&path, apply).unwrap(), ra.offset - 8 + 1);
        assert!(reader.read_loaded(ra).unwrap().stripped);
        assert_eq!(read_journal(&path).unwrap(), (ra.offset - 8 + 1, vec![]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_journal_left_next_to_another_store_is_dropped() {
        let dir = std::env::temp_dir().join(format!("z0prune-stale-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("blocks.z0");
        let (mut store, _, _) = BlockStore::open(&path).unwrap();
        let ra = store.append(&block(1, 100_000)).unwrap();
        drop(store);
        let file = File::open(&path).unwrap();
        let (slot, payload, check) = store::strip_record(&file, ra.offset - 8, file.metadata().unwrap().len()).unwrap();
        write_journal(&path, 777, &[Rewrite { at: ra.offset - 8, slot, payload, check }]).unwrap();
        // Another store in its place, its first record of the same length at the same offset.
        let journal = journal_path(&path);
        std::fs::rename(&journal, dir.join("held")).unwrap();
        std::fs::remove_file(&path).unwrap();
        let (mut other, _, _) = BlockStore::open(&path).unwrap();
        let rb = other.append(&block(5, 100_000)).unwrap();
        other.append(&block(6, 10)).unwrap();
        drop(other);
        std::fs::rename(dir.join("held"), &journal).unwrap();
        assert_eq!(rb, ra);
        let (store, blocks, truncated) = BlockStore::open(&path).unwrap();
        assert!(!truncated);
        assert_eq!(blocks, vec![block(5, 100_000), block(6, 10)]);
        assert!(!store.reader().read_loaded(rb).unwrap().stripped);
        assert_eq!(read_journal(&path).unwrap(), (0, vec![]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn limits_without_and_with_pruning_past_the_checkpoint() {
        // Tip 100 000, depth 1 000, reorg base 99 000, checkpoint 50 000.
        assert_eq!(bounds(100_000, 1_000, 99_000, 50_000, false), (50_000, 50_000));
        assert_eq!(bounds(100_000, 1_000, 99_000, 50_000, true), (99_000, 99_000));
        // One day deep: the node keeps one day of undo data, so the reorg base is there too.
        assert_eq!(bounds(100_000, 2_880, 97_120, 50_000, true), (97_120, 97_120));
        // A chain still below its checkpoint, or one without it.
        assert_eq!(bounds(30_000, 1_000, 29_500, 0, false), (0, 0));
        assert_eq!(bounds(30_000, 1_000, 29_500, 25_000, false), (25_000, 25_000));
        assert_eq!(bounds(30_000, 1_000, 28_000, 25_000, true), (28_000, 28_000));
    }

    #[test]
    fn the_default_depth_is_two_weeks_and_never_below_the_reorg_horizon() {
        assert_eq!(default_depth(30), 40_320);
        assert_eq!(default_depth(120), crate::votes::REORG_HORIZON);
    }

    #[test]
    fn a_journal_round_trips_and_a_torn_one_is_ignored() {
        let r = Rewrite { at: 16, slot: 900, payload: vec![2; 300], check: [7; 64] };
        let bytes = encode(4242, std::slice::from_ref(&r));
        assert_eq!(decode(&bytes), Some((4242, vec![r])));
        assert_eq!(decode(&bytes[..bytes.len() - 1]), None);
        let mut flipped = bytes.clone();
        flipped[40] ^= 1;
        assert_eq!(decode(&flipped), None);
        assert_eq!(decode(&encode(9, &[])), Some((9, vec![])));
    }
}
