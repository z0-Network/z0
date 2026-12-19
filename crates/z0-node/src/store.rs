//! Append-only block store.
//!
//! File: 16-byte header `Z0-BLOCKS-v2\n` + 3 zero bytes, then records:
//!
//!   len: u64 BE (payload length)
//!   payload: kind u8 (1 = block) | header [181] | seal_len u32 BE | seal | body (encode_body)
//!   check: [u8; 64] = SHA3-512("z0.node.block-record.v2" || len || payload up to the body
//!          || block id)
//!
//! The block id is the ledger's (`z0_ledger::block_id_of_digest`): SHA3-512 over parent,
//! height and the body's digest form, in which every body field enters in full or by its
//! SHA3-512. So the check binds every payload byte, while each proof is hashed once, for the
//! body digest that validation needs anyway: on append the caller has it, on open it is
//! computed here and handed to replay ([`Opened`]). A body that does not decode has no id and
//! its record counts as damaged.
//!
//! Every block the chain accepted (tip or side branch) is appended and fsynced, in arrival
//! order. Opening replays all records through validation (proofs are not verified again).
//! An incomplete or checksum-failing FINAL record is an interrupted append and is truncated;
//! anything else refuses.
//! This detects accidental corruption, not a malicious rewrite of the file.
//!
//! The fsync may run after the append returns ([`BlockStore::append_unsynced`],
//! [`PendingSync`]), so the node does not hold its lock through it. At most one record is
//! ever unsynced: an append first syncs the record before it if that is still pending. A crash therefore loses at most
//! the last record, as a torn or missing tail, never a record with a synced one after it.
//!
//! Memory: opening streams the file one record at a time, and the node keeps only a
//! [`BlockRef`] (offset and length) per block; bodies are read back from disk on demand through
//! a [`BlockReader`], which needs no node lock (records are never rewritten once appended).

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use sha3::{Digest, Sha3_512};
use z0_ledger::archive::Column;
use z0_ledger::{block_id_of_digest, decode_block_body, BlockBody, BlockId, BodyDigest, BodySource, Ledger, StakeTx};
use z0_mining::header::{ChildHeader, HEADER_BYTES};

pub const MAGIC: &[u8; 16] = b"Z0-BLOCKS-v2\n\0\0\0";
const KIND_BLOCK: u8 = 1;
/// Upper bound on one record (a block with maximum proofs); refuses absurd lengths early.
const MAX_RECORD: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredBlock {
    pub header: Vec<u8>,
    pub seal: Vec<u8>,
    pub body: Vec<u8>,
}

/// A stored block as opening checked it: decoded, with the body digest its check is made of.
pub struct Opened {
    pub header: ChildHeader,
    pub seal: Vec<u8>,
    pub body: BlockBody,
    pub stake: Vec<StakeTx>,
    pub digest: BodyDigest,
}

#[derive(Debug)]
pub enum StoreError {
    Io(io::Error),
    /// Damage before the final record, or an unknown header/kind.
    Corrupt(&'static str),
}

impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> Self {
        StoreError::Io(e)
    }
}

/// Where one block's record payload lives in the store file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockRef {
    /// Offset of the payload (after the length field).
    pub offset: u64,
    /// Payload length (kind byte, header, seal length, seal, body).
    pub len: u64,
}

z0_ledger::snap_struct!(BlockRef { offset, len });

pub struct BlockStore {
    file: Arc<File>,
    /// End of the last complete record (where the next one is appended).
    end: u64,
    reader: Arc<BlockReader>,
    /// Set while an appended record waits for its fsync.
    unsynced: Arc<Mutex<bool>>,
}

/// A block record ready to append: encoded and checksummed. Needs no store state, so it is
/// built before the node lock is taken.
pub struct Record {
    bytes: Vec<u8>,
}

impl Record {
    /// `id`: the ledger id of exactly this header and body.
    pub fn new(header: &[u8], seal: &[u8], body: &[u8], id: &BlockId) -> Self {
        let payload_len = 1 + header.len() + 4 + seal.len() + body.len();
        let mut bytes = Vec::with_capacity(8 + payload_len + 64);
        bytes.extend_from_slice(&(payload_len as u64).to_be_bytes());
        bytes.push(KIND_BLOCK);
        bytes.extend_from_slice(header);
        bytes.extend_from_slice(&(seal.len() as u32).to_be_bytes());
        bytes.extend_from_slice(seal);
        let len: [u8; 8] = bytes[..8].try_into().expect("length field");
        let check = checksum(&len, &bytes[8..], id);
        bytes.extend_from_slice(body);
        bytes.extend_from_slice(&check);
        Self { bytes }
    }

    /// The record of `b`, hashing its body (`None` if the block does not decode).
    pub fn of(b: &StoredBlock) -> Option<Self> {
        let header = ChildHeader::from_bytes(&b.header)?;
        let (body, stake) = decode_block_body(&b.body)?;
        let id = block_id_of_digest(&header.parent, header.height, &BodyDigest::of(&body, &stake));
        Some(Self::new(&b.header, &b.seal, &b.body, &id))
    }

    fn payload_len(&self) -> u64 {
        (self.bytes.len() - 8 - 64) as u64
    }
}

/// The fsync an unsynced append still owes. Run it without the node lock; it does nothing if
/// a later append or another handle synced already.
#[derive(Clone)]
pub struct PendingSync {
    file: Arc<File>,
    unsynced: Arc<Mutex<bool>>,
}

impl PendingSync {
    pub fn run(&self) -> io::Result<()> {
        let mut unsynced = self.unsynced.lock().unwrap_or_else(|e| e.into_inner());
        if *unsynced {
            self.file.sync_data()?;
            *unsynced = false;
        }
        Ok(())
    }
}

/// Reads stored blocks by [`BlockRef`] with positional reads on its own file handle: no lock,
/// safe beside appends.
pub struct BlockReader {
    file: File,
    /// Offsets of records whose checksum this reader already verified: records are never
    /// rewritten in place, so a block served again is not hashed again.
    checked: Mutex<HashSet<u64>>,
}

#[cfg(unix)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(file, buf, offset)
}

#[cfg(windows)]
fn read_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    while !buf.is_empty() {
        match std::os::windows::fs::FileExt::seek_read(file, buf, offset)? {
            0 => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short read")),
            n => {
                buf = &mut buf[n..];
                offset += n as u64;
            }
        }
    }
    Ok(())
}

impl BlockReader {
    fn new(file: File) -> Self {
        Self { file, checked: Mutex::new(HashSet::new()) }
    }

    /// The block whose record payload `r` points at.
    pub fn read(&self, r: BlockRef) -> io::Result<StoredBlock> {
        if r.len > MAX_RECORD {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "block record too large"));
        }
        let bad = |what| io::Error::new(io::ErrorKind::InvalidData, what);
        let start = r.offset.checked_sub(8).ok_or_else(|| bad("bad block record offset"))?;
        let mut record = vec![0u8; 8 + r.len as usize + 64];
        read_at(&self.file, &mut record, start)?;
        let (len, rest) = record.split_at(8);
        let (payload, check) = rest.split_at(r.len as usize);
        let len: [u8; 8] = len.try_into().expect("8 bytes");
        if u64::from_be_bytes(len) != r.len {
            return Err(bad("stored block record fails its checksum"));
        }
        if !self.checked.lock().unwrap().contains(&r.offset) {
            if open_record(&len, payload).is_none_or(|(_, c)| c[..] != *check) {
                return Err(bad("stored block record fails its checksum"));
            }
            self.checked.lock().unwrap().insert(r.offset);
        }
        decode(payload).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "stored block record does not decode"))
    }
}

/// Every stored block by id at or above the ledger's archive base: its height and where its
/// record lives. Shared by the node and the ledger's [`StoreBodies`].
#[derive(Clone, Default)]
pub struct BlockIndex(Arc<RwLock<HashMap<BlockId, (u64, BlockRef)>>>);

/// Heights between two passes of [`BlockIndex::prune_below`].
const PRUNE_STEP: u64 = 64;

impl BlockIndex {
    /// Forget the blocks below `height` (every `PRUNE_STEP` heights).
    pub fn prune_below(&self, height: u64) {
        if height % PRUNE_STEP == 0 {
            self.0.write().unwrap_or_else(|e| e.into_inner()).retain(|_, (h, _)| *h >= height);
        }
    }

    /// Every entry (a checkpoint).
    pub fn entries(&self) -> Vec<(BlockId, u64, BlockRef)> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).iter().map(|(id, (h, r))| (*id, *h, *r)).collect()
    }

    pub fn get(&self, id: &BlockId) -> Option<(u64, BlockRef)> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).get(id).copied()
    }

    pub fn contains(&self, id: &BlockId) -> bool {
        self.0.read().unwrap_or_else(|e| e.into_inner()).contains_key(id)
    }

    pub fn insert(&self, id: BlockId, height: u64, at: BlockRef) {
        self.0.write().unwrap_or_else(|e| e.into_inner()).insert(id, (height, at));
    }

    pub fn len(&self) -> usize {
        self.0.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Where the best-chain blocks below the ledger's archive base are stored, by height (height 0,
/// the genesis, has no record).
pub struct ArchivedRefs {
    column: Column,
}

impl ArchivedRefs {
    pub fn open(path: &Path) -> io::Result<Self> {
        Ok(Self { column: Column::open(path, b"z0.node.block-ref.v1", 16)? })
    }

    pub fn len(&self) -> u64 {
        self.column.len()
    }

    pub fn is_empty(&self) -> bool {
        self.column.is_empty()
    }

    pub fn get(&self, height: u64) -> Option<BlockRef> {
        if height == 0 {
            return None;
        }
        let b = self.column.get(height).ok()?;
        let word = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().expect("8 bytes"));
        Some(BlockRef { offset: word(0), len: word(8) })
    }

    pub fn truncate(&mut self, len: u64) -> io::Result<()> {
        if self.column.len() < len {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "block refs shorter than the checkpoint"));
        }
        self.column.truncate(len)
    }

    pub fn sync(&self) -> io::Result<()> {
        self.column.sync()
    }

    pub fn cache_bytes(&self) -> usize {
        self.column.cache_bytes()
    }

    /// Move the refs of the active blocks below the ledger's archive base out of `index`.
    pub fn catch_up(&mut self, ledger: &Ledger, index: &BlockIndex) -> io::Result<()> {
        let base = ledger.archive_base();
        while self.column.len() < base {
            let h = self.column.len();
            let r = match h {
                0 => BlockRef { offset: 0, len: 0 },
                h => {
                    let id = ledger.block_at(h).ok_or_else(|| io::Error::other("archived height without a block"))?;
                    index.get(&id).map(|(_, r)| r).ok_or_else(|| io::Error::other("archived block missing from the block index"))?
                }
            };
            let mut b = [0u8; 16];
            b[..8].copy_from_slice(&r.offset.to_le_bytes());
            b[8..].copy_from_slice(&r.len.to_le_bytes());
            self.column.push(&b)?;
            index.prune_below(h + 1);
        }
        Ok(())
    }
}

/// Block bodies the ledger dropped from memory, read back from the store file.
pub struct StoreBodies {
    pub index: BlockIndex,
    pub path: PathBuf,
}

impl BodySource for StoreBodies {
    fn load(&self, id: &BlockId) -> Option<(BlockBody, Vec<StakeTx>)> {
        let (_, at) = self.index.get(id)?;
        let reader = BlockReader::new(File::open(&self.path).ok()?);
        decode_block_body(&reader.read(at).ok()?.body)
    }
}

/// Records read at once while opening, by payload bytes and by count.
const OPEN_BATCH_BYTES: u64 = 32 << 20;
const OPEN_BATCH_RECORDS: usize = 1024;

/// The length field, check and payload of the record at `at`, if it is whole.
fn read_raw(file: &File, at: u64, size: u64) -> Option<([u8; 8], [u8; 64], Vec<u8>)> {
    let mut len_bytes = [0u8; 8];
    if at.checked_add(8)? > size {
        return None;
    }
    read_at(file, &mut len_bytes, at).ok()?;
    let len = u64::from_be_bytes(len_bytes);
    if len > MAX_RECORD {
        return None;
    }
    let end = at.checked_add(8)?.checked_add(len)?;
    if end.checked_add(64)? > size {
        return None;
    }
    let mut payload = vec![0u8; len as usize];
    read_at(file, &mut payload, at + 8).ok()?;
    let mut check = [0u8; 64];
    read_at(file, &mut check, end).ok()?;
    Some((len_bytes, check, payload))
}

/// Read the records of the store file at `path` in order without changing it. `each` gets
/// each record's offset, its whole length (length field, payload and check) and the block.
/// Stops at the first record that is cut short or fails its check; returns where it stopped
/// and the file size.
pub fn scan(path: &Path, mut each: impl FnMut(u64, u64, Opened) -> Result<(), String>) -> Result<(u64, u64), String> {
    let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let size = file.metadata().map_err(|e| e.to_string())?.len();
    let mut magic = [0u8; 16];
    if size < MAGIC.len() as u64 || read_at(&file, &mut magic, 0).is_err() || &magic != MAGIC {
        return Err("not a z0 block store".into());
    }
    let mut at = MAGIC.len() as u64;
    while let Some((len, check, payload)) = read_raw(&file, at, size) {
        match open_record(&len, &payload) {
            Some((block, expected)) if expected == check => {
                let whole = 8 + payload.len() as u64 + 64;
                each(at, whole, block)?;
                at += whole;
            }
            _ => break,
        }
    }
    Ok((at, size))
}

/// `head`: the payload up to the body.
fn checksum(len: &[u8; 8], head: &[u8], id: &BlockId) -> [u8; 64] {
    let mut h = Sha3_512::new();
    h.update(b"z0.node.block-record.v2");
    h.update(len);
    h.update(head);
    h.update(id);
    h.finalize().into()
}

/// Decode a record payload and compute the check it must carry; `None` if it does not decode.
fn open_record(len: &[u8; 8], p: &[u8]) -> Option<(Opened, [u8; 64])> {
    if p.first() != Some(&KIND_BLOCK) || p.len() < 1 + HEADER_BYTES + 4 {
        return None;
    }
    let at = 1 + HEADER_BYTES;
    let seal_len = u32::from_be_bytes(p[at..at + 4].try_into().ok()?) as usize;
    let body_at = (at + 4).checked_add(seal_len).filter(|&end| end <= p.len())?;
    let header = ChildHeader::from_bytes(&p[1..at])?;
    let (body, stake) = decode_block_body(&p[body_at..])?;
    let digest = BodyDigest::of(&body, &stake);
    let check = checksum(len, &p[..body_at], &block_id_of_digest(&header.parent, header.height, &digest));
    Some((Opened { header, seal: p[at + 4..body_at].to_vec(), body, stake, digest }, check))
}

pub fn encode(b: &StoredBlock) -> Vec<u8> {
    let mut p = Vec::with_capacity(1 + b.header.len() + 4 + b.seal.len() + b.body.len());
    p.push(KIND_BLOCK);
    p.extend_from_slice(&b.header);
    p.extend_from_slice(&(b.seal.len() as u32).to_be_bytes());
    p.extend_from_slice(&b.seal);
    p.extend_from_slice(&b.body);
    p
}

fn decode(p: &[u8]) -> Option<StoredBlock> {
    if p.first() != Some(&KIND_BLOCK) || p.len() < 1 + HEADER_BYTES + 4 {
        return None;
    }
    let header = p[1..1 + HEADER_BYTES].to_vec();
    let at = 1 + HEADER_BYTES;
    let seal_len = u32::from_be_bytes(p[at..at + 4].try_into().ok()?) as usize;
    let seal = p.get(at + 4..at + 4 + seal_len)?.to_vec();
    let body = p[at + 4 + seal_len..].to_vec();
    Some(StoredBlock { header, seal, body })
}

impl BlockStore {
    /// Open (creating if absent). Returns the stored blocks in order and whether a torn final
    /// record was truncated. Holds every block in memory: tests and tools; z0d uses
    /// [`BlockStore::open_with`].
    pub fn open(path: &Path) -> Result<(Self, Vec<StoredBlock>, bool), StoreError> {
        let mut blocks = Vec::new();
        let (store, truncated) = Self::open_with(path, |_, b| {
            let body = z0_ledger::encode_block_body(&b.body, &b.stake);
            blocks.push(StoredBlock { header: b.header.to_bytes().to_vec(), seal: b.seal, body });
            Ok::<(), StoreError>(())
        })?;
        Ok((store, blocks, truncated))
    }

    /// Open (creating if absent), handing each stored block to `each` in order (the file is
    /// streamed, never held whole). Returns whether a torn final record was truncated.
    pub fn open_with<E: From<StoreError>>(path: &Path, each: impl FnMut(BlockRef, Opened) -> Result<(), E>) -> Result<(Self, bool), E> {
        Self::open_from(path, MAGIC.len() as u64, each)
    }

    /// As [`BlockStore::open_with`] for the records from offset `from` on (the end of the store
    /// a checkpoint was written at): the ones before it are not read. Records are checked in
    /// batches on up to four threads, then handed to `each` in order.
    pub fn open_from<E: From<StoreError>>(path: &Path, from: u64, mut each: impl FnMut(BlockRef, Opened) -> Result<(), E>) -> Result<(Self, bool), E> {
        let io = |e: io::Error| E::from(StoreError::Io(e));
        let mut file = OpenOptions::new().read(true).append(true).create(true).open(path).map_err(io)?;
        let size = file.metadata().map_err(io)?.len();
        if size == 0 && from == MAGIC.len() as u64 {
            file.write_all(MAGIC).map_err(io)?;
            file.sync_data().map_err(io)?;
            let reader = Arc::new(BlockReader::new(File::open(path).map_err(io)?));
            return Ok((Self { file: Arc::new(file), end: MAGIC.len() as u64, reader, unsynced: Arc::default() }, false));
        }
        let mut magic = [0u8; 16];
        if size < MAGIC.len() as u64 || read_at(&file, &mut magic, 0).is_err() || &magic != MAGIC {
            return Err(StoreError::Corrupt("not a z0 block store").into());
        }
        if from < MAGIC.len() as u64 || from > size {
            return Err(StoreError::Corrupt("checkpoint past the end of the block store").into());
        }
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get()).min(4);
        let mut at = from;
        let mut truncated = false;
        while at < size {
            // Raw records up to the batch size, stopping at the first one that is cut short.
            let mut raw: Vec<(u64, [u8; 8], Vec<u8>, [u8; 64])> = Vec::new();
            let mut bytes = 0u64;
            let mut next = at;
            while next < size && bytes < OPEN_BATCH_BYTES && raw.len() < OPEN_BATCH_RECORDS {
                let Some(r) = read_raw(&file, next, size) else { break };
                bytes += r.2.len() as u64;
                next += 8 + r.2.len() as u64 + 64;
                raw.push((next, r.0, r.2, r.1));
            }
            let opened: Vec<Option<(Opened, [u8; 64])>> = if threads > 1 && raw.len() > 1 {
                let chunk = raw.len().div_ceil(threads);
                std::thread::scope(|scope| {
                    let parts: Vec<_> = raw.chunks(chunk).map(|c| scope.spawn(move || c.iter().map(|(_, len, p, _)| open_record(len, p)).collect::<Vec<_>>())).collect();
                    parts.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect()
                })
            } else {
                raw.iter().map(|(_, len, p, _)| open_record(len, p)).collect()
            };
            let mut damaged = raw.is_empty();
            for ((end, _, payload, check), o) in raw.iter().zip(opened) {
                match o {
                    Some((block, expected)) if expected == *check => {
                        each(BlockRef { offset: at + 8, len: payload.len() as u64 }, block)?;
                        at = *end;
                    }
                    _ => {
                        damaged = true;
                        break;
                    }
                }
            }
            if damaged {
                // Only a damaged FINAL record may be dropped: any later valid record means
                // the damage is in the middle. (Error path: the tail is read whole.)
                let start = at;
                let mut tail = vec![0u8; (size - start) as usize];
                read_at(&file, &mut tail, start).map_err(io)?;
                if Self::any_valid_record_after(&tail, 0) {
                    return Err(StoreError::Corrupt("damaged record before the end").into());
                }
                file.set_len(start).map_err(io)?;
                file.sync_data().map_err(io)?;
                truncated = true;
                break;
            }
        }
        file.seek(SeekFrom::End(0)).map_err(io)?;
        let reader = Arc::new(BlockReader::new(File::open(path).map_err(io)?));
        Ok((Self { file: Arc::new(file), end: at, reader, unsynced: Arc::default() }, truncated))
    }

    /// Remove the record starting at `at` and every record after it, before the store is
    /// opened. Returns how many records went. The cut is synced before this returns; a crash
    /// before that leaves the records in place, to be cut again on the next start.
    pub fn cut(path: &Path, at: u64) -> io::Result<usize> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let size = file.metadata()?.len();
        if at < MAGIC.len() as u64 || at > size {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "cut outside the block store"));
        }
        let mut removed = 0;
        let mut next = at;
        let mut len = [0u8; 8];
        while next + 8 <= size && read_at(&file, &mut len, next).is_ok() {
            removed += 1;
            next = next.saturating_add(8 + 64).saturating_add(u64::from_be_bytes(len));
        }
        file.set_len(at)?;
        file.sync_data()?;
        Ok(removed)
    }

    /// End of the last record (where the next one goes).
    pub fn end(&self) -> u64 {
        self.end
    }

    /// Wait for the fsync an earlier append still owes.
    pub fn sync(&self) -> io::Result<()> {
        self.pending_sync().run()
    }

    /// The lock-free reader of this store's blocks.
    pub fn reader(&self) -> Arc<BlockReader> {
        self.reader.clone()
    }

    fn any_valid_record_after(bytes: &[u8], from: usize) -> bool {
        // Conservative: a record start is valid if its checksum verifies at some later offset.
        (from + 1..bytes.len()).any(|at| {
            let Some(len_bytes) = bytes.get(at..at + 8) else { return false };
            let len = u64::from_be_bytes(len_bytes.try_into().unwrap());
            if len == 0 || len > MAX_RECORD {
                return false;
            }
            let Some(end) = (at + 8).checked_add(len as usize) else { return false };
            match (bytes.get(at + 8..end), bytes.get(end..end + 64)) {
                (Some(p), Some(c)) => open_record(len_bytes.try_into().unwrap(), p).is_some_and(|(_, check)| c == check),
                _ => false,
            }
        })
    }

    /// The fsync still owed by an earlier append, if any.
    pub fn pending_sync(&self) -> PendingSync {
        PendingSync { file: self.file.clone(), unsynced: self.unsynced.clone() }
    }

    /// Append and fsync one block; returns where its payload lives.
    pub fn append(&mut self, block: &StoredBlock) -> Result<BlockRef, StoreError> {
        let record = Record::of(block).ok_or(StoreError::Corrupt("block does not decode"))?;
        let (r, sync) = self.append_unsynced(&record)?;
        sync.run()?;
        Ok(r)
    }

    /// Append one record without waiting for its fsync, which the returned handle owes. A
    /// record still unsynced from an earlier append is synced first, so that no record is
    /// ever written behind an unsynced one.
    pub fn append_unsynced(&mut self, rec: &Record) -> Result<(BlockRef, PendingSync), StoreError> {
        let mut unsynced = self.unsynced.lock().unwrap_or_else(|e| e.into_inner());
        if *unsynced {
            self.file.sync_data()?;
            *unsynced = false;
        }
        (&*self.file).write_all(&rec.bytes)?;
        *unsynced = true;
        let r = BlockRef { offset: self.end + 8, len: rec.payload_len() };
        self.end += rec.bytes.len() as u64;
        Ok((r, PendingSync { file: self.file.clone(), unsynced: self.unsynced.clone() }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(n: u8, proof: usize) -> StoredBlock {
        let header = ChildHeader { version: 2, family: 1, parent: [n; 64], height: n.into(), body_root: [n; 64], time: n.into(), target: [0xFF; 32] };
        let body = BlockBody {
            header_commitment: [n; 64],
            reward_outputs: vec![[n; 64]],
            payments: vec![z0_ledger::PaymentTx::new(vec![n; 3], vec![n; proof], 1)],
            reward_openings: vec![],
            aggregate: None,
        };
        StoredBlock { header: header.to_bytes().to_vec(), seal: vec![n ^ 0xFF; 7], body: z0_ledger::encode_block_body(&body, &[]) }
    }

    fn record(b: &StoredBlock) -> Record {
        Record::of(b).unwrap()
    }

    #[test]
    fn blocks_are_read_back_by_reference_and_reopened_streaming() {
        let path = std::env::temp_dir().join(format!("z0store-refs-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let (mut store, blocks, _) = BlockStore::open(&path).unwrap();
        assert!(blocks.is_empty());
        let (a, b) = (block(1, 100), block(2, 5000));
        let (ra, rb) = (store.append(&a).unwrap(), store.append(&b).unwrap());
        let reader = store.reader();
        assert_eq!(reader.read(rb).unwrap(), b);
        assert_eq!(reader.read(ra).unwrap(), a);
        drop(store);
        let mut seen = vec![];
        let (store, truncated) = BlockStore::open_with(&path, |r, s| {
            seen.push((r, s.header.height, s.digest));
            Ok::<(), StoreError>(())
        })
        .unwrap();
        assert!(!truncated);
        let digest = |b: &StoredBlock| {
            let (body, stake) = decode_block_body(&b.body).unwrap();
            BodyDigest::of(&body, &stake)
        };
        assert_eq!(seen, vec![(ra, 1, digest(&a)), (rb, 2, digest(&b))]);
        drop(store);
        assert_eq!(BlockStore::open(&path).unwrap().1, vec![a.clone(), b]);
        let (store, _, _) = BlockStore::open(&path).unwrap();
        // A torn final record is truncated; appends continue after the last whole record.
        drop(store);
        std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(&[0, 0, 0, 0, 0, 0, 1]).unwrap();
        let (mut store, blocks, truncated) = BlockStore::open(&path).unwrap();
        assert!(truncated && blocks.len() == 2);
        let rc = store.append(&block(3, 9)).unwrap();
        assert_eq!(store.reader().read(rc).unwrap(), block(3, 9));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_cut_removes_a_record_and_every_one_after_it() {
        let path = std::env::temp_dir().join(format!("z0store-cut-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let (mut store, _, _) = BlockStore::open(&path).unwrap();
        let refs: Vec<BlockRef> = (1..=4).map(|n| store.append(&block(n, 50 * n as usize)).unwrap()).collect();
        drop(store);
        assert_eq!(BlockStore::cut(&path, refs[1].offset - 8).unwrap(), 3);
        let (mut store, blocks, truncated) = BlockStore::open(&path).unwrap();
        assert_eq!((blocks, truncated), (vec![block(1, 50)], false));
        assert_eq!(store.append(&block(5, 1)).unwrap().offset, refs[1].offset);
        assert!(BlockStore::cut(&path, 1).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn an_unsynced_append_is_synced_by_the_next_one() {
        let path = std::env::temp_dir().join(format!("z0store-unsynced-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let (mut store, _, _) = BlockStore::open(&path).unwrap();
        let (a, b) = (block(1, 300), block(2, 40));
        assert_eq!(record(&a).bytes[8..8 + encode(&a).len()], encode(&a)[..]);
        let (ra, first) = store.append_unsynced(&record(&a)).unwrap();
        assert!(*store.unsynced.lock().unwrap());
        let (rb, second) = store.append_unsynced(&record(&b)).unwrap();
        // Either handle syncs what is owed; the other then has nothing to do.
        second.run().unwrap();
        assert!(!*store.unsynced.lock().unwrap());
        first.run().unwrap();
        drop(store);
        let (_, blocks, truncated) = BlockStore::open(&path).unwrap();
        assert!(!truncated);
        assert_eq!(blocks, vec![a, b]);
        assert_eq!((ra.len, rb.offset), (encode(&block(1, 300)).len() as u64, ra.offset + ra.len + 64 + 8));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_changed_proof_byte_fails_the_check() {
        let path = std::env::temp_dir().join(format!("z0store-flip-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let (mut store, _, _) = BlockStore::open(&path).unwrap();
        let (a, b) = (block(1, 300), block(2, 400));
        let ra = store.append(&a).unwrap();
        let rb = store.append(&b).unwrap();
        drop(store);
        let flip = |at: u64| {
            let mut bytes = std::fs::read(&path).unwrap();
            bytes[at as usize] ^= 1;
            std::fs::write(&path, bytes).unwrap();
        };
        // In the final record: a torn append, truncated.
        flip(rb.offset + rb.len - 20);
        let (_, blocks, truncated) = BlockStore::open(&path).unwrap();
        assert!(truncated);
        assert_eq!(blocks, vec![a.clone()]);
        // Before another record: damage, refused.
        let (mut store, _, _) = BlockStore::open(&path).unwrap();
        store.append(&b).unwrap();
        drop(store);
        flip(ra.offset + ra.len - 20);
        assert!(matches!(BlockStore::open(&path), Err(StoreError::Corrupt(_))));
        let _ = std::fs::remove_file(&path);
    }
}
