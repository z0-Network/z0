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
//! a [`BlockReader`], which needs no node lock.
//!
//! Digest form (`crate::stripped`): kind 2 records hold the body without its proofs,
//!
//!   payload: kind u8 (2) | header [181] | seal_len u32 BE | seal | body_len u64 BE | body
//!            (digest form) | anything up to `len`
//!   check: as above over the payload up to the body, body_len included
//!
//! A fresh node writes blocks it synced in this form as such. A node that drops proofs
//! (`crate::prune`) rewrites old kind 1 records in place as kind 2 records of the same length:
//! the bytes after the digest-form body are unused, and freed on file systems that can punch
//! holes. Offsets and lengths never change, so every [`BlockRef`] stays valid. A rewrite is
//! journaled ([`PRUNE_JOURNAL`]) and applied again on open if it was interrupted.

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
pub(crate) const KIND_BLOCK: u8 = 1;
pub(crate) const KIND_STRIPPED: u8 = 2;
/// Kind, header and seal length: the start of every payload.
pub(crate) const HEAD: usize = 1 + HEADER_BYTES + 4;
/// Pending in-place rewrites of the block store, next to it (`crate::prune`).
pub const PRUNE_JOURNAL: &str = "blocks.z0.prune";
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
    /// In digest form (`stripped`) the dropped proofs are empty; `digest` still has them.
    pub body: BlockBody,
    pub stake: Vec<StakeTx>,
    pub digest: BodyDigest,
    pub stripped: bool,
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

    /// A kind 2 record: `body` in digest form (`crate::stripped`), `id` the block's id.
    pub fn stripped(header: &[u8], seal: &[u8], body: &[u8], id: &BlockId) -> Self {
        let len = (HEAD + seal.len() + 8 + body.len()) as u64;
        let (payload, check) = stripped_payload(header, seal, body, id, len);
        let mut bytes = Vec::with_capacity(8 + payload.len() + 64);
        bytes.extend_from_slice(&len.to_be_bytes());
        bytes.extend_from_slice(&payload);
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

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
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

/// Reads stored blocks by [`BlockRef`] with positional reads on its own file handle: safe
/// beside appends, and beside rewrites made through [`BlockReader::rewriting`].
pub struct BlockReader {
    file: File,
    /// Offsets of records whose checksum this reader already verified: a record changes only
    /// through [`BlockReader::rewriting`], which forgets it, so a block served again is not
    /// hashed again.
    checked: Mutex<HashSet<u64>>,
    /// Held for reading by every read, for writing while records are rewritten in place.
    gate: RwLock<()>,
}

/// A block as stored: in full, or in digest form (`stripped`, `block.body` then in the
/// encoding of `crate::stripped`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loaded {
    pub block: StoredBlock,
    pub stripped: bool,
}

#[cfg(unix)]
fn write_at(file: &File, buf: &[u8], offset: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::write_all_at(file, buf, offset)
}

#[cfg(windows)]
fn write_at(file: &File, mut buf: &[u8], mut offset: u64) -> io::Result<()> {
    while !buf.is_empty() {
        match std::os::windows::fs::FileExt::seek_write(file, buf, offset)? {
            0 => return Err(io::Error::new(io::ErrorKind::WriteZero, "short write")),
            n => {
                buf = &buf[n..];
                offset += n as u64;
            }
        }
    }
    Ok(())
}

/// Give the bytes `offset..offset + len` back to the file system where it supports holes;
/// they read as zeros afterwards. Elsewhere the bytes stay as they are.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn punch_hole(file: &File, offset: u64, len: u64) {
    use std::os::unix::io::AsRawFd;
    if len == 0 {
        return;
    }
    let (Ok(offset), Ok(len)) = (libc::off_t::try_from(offset), libc::off_t::try_from(len)) else { return };
    // Best effort: a file system without hole support keeps the bytes.
    // SAFETY: fallocate takes a descriptor `file` keeps open for the call and plain integers;
    // it touches no memory of this process.
    unsafe {
        libc::fallocate(file.as_raw_fd(), libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE, offset, len);
    }
}

/// APFS frees whole file system blocks only: the range is shrunk to them.
#[cfg(target_os = "macos")]
fn punch_hole(file: &File, offset: u64, len: u64) {
    use std::os::unix::io::AsRawFd;
    const BLOCK: u64 = 4096;
    let start = offset.div_ceil(BLOCK) * BLOCK;
    let end = (offset + len) / BLOCK * BLOCK;
    if end <= start {
        return;
    }
    let (Ok(start), Ok(len)) = (libc::off_t::try_from(start), libc::off_t::try_from(end - start)) else { return };
    let arg = libc::fpunchhole_t { fp_flags: 0, reserved: 0, fp_offset: start, fp_length: len };
    // SAFETY: fcntl reads `arg`, which lives for the call, on a descriptor `file` keeps open.
    unsafe {
        libc::fcntl(file.as_raw_fd(), libc::F_PUNCHHOLE, &arg);
    }
}

/// NTFS: the file is made sparse once, then the range is zeroed, which frees its clusters.
#[cfg(windows)]
fn punch_hole(file: &File, offset: u64, len: u64) {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Ioctl::{FILE_ZERO_DATA_INFORMATION, FSCTL_SET_SPARSE, FSCTL_SET_ZERO_DATA};
    use windows_sys::Win32::System::IO::DeviceIoControl;
    let (Ok(start), Ok(end)) = (i64::try_from(offset), i64::try_from(offset.saturating_add(len))) else { return };
    if len == 0 {
        return;
    }
    let handle = file.as_raw_handle();
    let zero = FILE_ZERO_DATA_INFORMATION { FileOffset: start, BeyondFinalZero: end };
    let mut out = 0u32;
    // SAFETY: both calls take a handle `file` keeps open, read only the buffers given with
    // their sizes and write only `out`; no overlapped I/O.
    unsafe {
        DeviceIoControl(handle, FSCTL_SET_SPARSE, std::ptr::null(), 0, std::ptr::null_mut(), 0, &mut out, std::ptr::null_mut());
        DeviceIoControl(
            handle,
            FSCTL_SET_ZERO_DATA,
            (&zero as *const FILE_ZERO_DATA_INFORMATION).cast(),
            std::mem::size_of::<FILE_ZERO_DATA_INFORMATION>() as u32,
            std::ptr::null_mut(),
            0,
            &mut out,
            std::ptr::null_mut(),
        );
    }
}

#[cfg(not(any(all(target_os = "linux", target_env = "gnu"), target_os = "macos", windows)))]
fn punch_hole(_: &File, _: u64, _: u64) {}

/// Bytes the file system holds for `file`: its allocated blocks on Unix, its size on disk
/// on Windows (sparse ranges not counted).
pub(crate) fn allocated(file: &File) -> io::Result<u64> {
    let m = file.metadata()?;
    #[cfg(unix)]
    {
        Ok(std::os::unix::fs::MetadataExt::blocks(&m) * 512)
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{FileStandardInfo, GetFileInformationByHandleEx, FILE_STANDARD_INFO};
        // SAFETY: the call writes at most size_of::<FILE_STANDARD_INFO>() bytes into `info`,
        // on a handle `file` keeps open.
        let mut info: FILE_STANDARD_INFO = unsafe { std::mem::zeroed() };
        let ok = unsafe {
            GetFileInformationByHandleEx(file.as_raw_handle(), FileStandardInfo, (&mut info as *mut FILE_STANDARD_INFO).cast(), std::mem::size_of::<FILE_STANDARD_INFO>() as u32)
        };
        Ok(if ok != 0 { u64::try_from(info.AllocationSize).unwrap_or(m.len()) } else { m.len() })
    }
    #[cfg(not(any(unix, windows)))]
    Ok(m.len())
}

/// Give back the unused bytes of the digest-form record whose length field is at `at`, in a
/// file of `size` bytes: for a store copied without its holes. Returns how many bytes the
/// record leaves unused, `None` if it is not a digest-form record.
pub(crate) fn reclaim(file: &File, at: u64, size: u64) -> Option<u64> {
    let mut len = [0u8; 8];
    read_at(file, &mut len, at).ok()?;
    let slot = u64::from_be_bytes(len);
    if slot > MAX_RECORD || at.checked_add(whole(&len))? > size {
        return None;
    }
    let mut head = vec![0u8; HEAD];
    read_at(file, &mut head, at + 8).ok()?;
    if head[0] != KIND_STRIPPED {
        return None;
    }
    let seal_len = u32::from_be_bytes(head[HEAD - 4..].try_into().expect("4 bytes")) as u64;
    let mut body_len = [0u8; 8];
    read_at(file, &mut body_len, at + 8 + HEAD as u64 + seal_len).ok()?;
    let used = (HEAD as u64).checked_add(seal_len)?.checked_add(8)?.checked_add(u64::from_be_bytes(body_len))?;
    let unused = slot.checked_sub(used)?;
    punch_hole(file, at + 8 + used, unused);
    Some(unused)
}

/// The payload of the record whose length field is at `at` (`len` from that field), up to the
/// end of its body: unused bytes after a digest-form body are not read.
fn read_payload(file: &File, at: u64, len: u64) -> io::Result<Vec<u8>> {
    let bad = |what| io::Error::new(io::ErrorKind::InvalidData, what);
    if len < HEAD as u64 {
        return Err(bad("block record too short"));
    }
    let mut head = vec![0u8; HEAD];
    read_at(file, &mut head, at + 8)?;
    if head[0] != KIND_STRIPPED {
        let mut payload = vec![0u8; len as usize];
        payload[..HEAD].copy_from_slice(&head);
        read_at(file, &mut payload[HEAD..], at + 8 + HEAD as u64)?;
        return Ok(payload);
    }
    let seal_len = u32::from_be_bytes(head[HEAD - 4..].try_into().expect("4 bytes")) as u64;
    if HEAD as u64 + seal_len + 8 > len {
        return Err(bad("block record too short"));
    }
    head.resize(HEAD + seal_len as usize + 8, 0);
    read_at(file, &mut head[HEAD..], at + 8 + HEAD as u64)?;
    let body_len = u64::from_be_bytes(head[head.len() - 8..].try_into().expect("8 bytes"));
    let end = (head.len() as u64).checked_add(body_len).filter(|&e| e <= len).ok_or_else(|| bad("block record too short"))?;
    let start = head.len();
    head.resize(end as usize, 0);
    read_at(file, &mut head[start..], at + 8 + start as u64)?;
    Ok(head)
}

#[cfg(unix)]
pub(crate) fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(file, buf, offset)
}

#[cfg(windows)]
pub(crate) fn read_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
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
        Self { file, checked: Mutex::new(HashSet::new()), gate: RwLock::new(()) }
    }

    /// The length field, payload (up to the end of the body) and check of the record `r`.
    fn fetch(&self, r: BlockRef) -> io::Result<([u8; 8], Vec<u8>, [u8; 64])> {
        let bad = |what| io::Error::new(io::ErrorKind::InvalidData, what);
        if r.len > MAX_RECORD {
            return Err(bad("block record too large"));
        }
        let start = r.offset.checked_sub(8).ok_or_else(|| bad("bad block record offset"))?;
        let _read = self.gate.read().unwrap_or_else(|e| e.into_inner());
        let mut len = [0u8; 8];
        read_at(&self.file, &mut len, start)?;
        if u64::from_be_bytes(len) != r.len {
            return Err(bad("stored block record fails its checksum"));
        }
        let payload = read_payload(&self.file, start, r.len)?;
        let mut check = [0u8; 64];
        read_at(&self.file, &mut check, start + 8 + r.len)?;
        Ok((len, payload, check))
    }

    fn verify(&self, r: BlockRef, len: &[u8; 8], payload: &[u8], check: &[u8; 64]) -> io::Result<()> {
        if !self.checked.lock().unwrap_or_else(|e| e.into_inner()).contains(&r.offset) {
            if open_record(len, payload).is_none_or(|(_, c)| c != *check) {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "stored block record fails its checksum"));
            }
            self.checked.lock().unwrap_or_else(|e| e.into_inner()).insert(r.offset);
        }
        Ok(())
    }

    /// The block whose record payload `r` points at, in full. A block kept in digest form is
    /// refused (`ErrorKind::NotFound`): see [`BlockReader::read_loaded`].
    pub fn read(&self, r: BlockRef) -> io::Result<StoredBlock> {
        let loaded = self.read_loaded(r)?;
        if loaded.stripped {
            return Err(io::Error::new(io::ErrorKind::NotFound, "the proofs of this block were dropped"));
        }
        Ok(loaded.block)
    }

    /// The header and seal of the record `r`, and whether it is in digest form, without the
    /// body and unchecked: for a body taken from elsewhere (`crate::statements`).
    pub fn read_head(&self, r: BlockRef) -> io::Result<(Vec<u8>, Vec<u8>, bool)> {
        let bad = |what| io::Error::new(io::ErrorKind::InvalidData, what);
        if r.len < HEAD as u64 || r.len > MAX_RECORD {
            return Err(bad("bad block record length"));
        }
        let _read = self.gate.read().unwrap_or_else(|e| e.into_inner());
        let mut head = vec![0u8; HEAD];
        read_at(&self.file, &mut head, r.offset)?;
        let seal_len = u32::from_be_bytes(head[HEAD - 4..].try_into().expect("4 bytes")) as u64;
        if !(head[0] == KIND_BLOCK || head[0] == KIND_STRIPPED) || HEAD as u64 + seal_len > r.len {
            return Err(bad("stored block record does not decode"));
        }
        let mut seal = vec![0u8; seal_len as usize];
        read_at(&self.file, &mut seal, r.offset + HEAD as u64)?;
        Ok((head[1..1 + HEADER_BYTES].to_vec(), seal, head[0] == KIND_STRIPPED))
    }

    /// The block whose record payload `r` points at, as stored.
    pub fn read_loaded(&self, r: BlockRef) -> io::Result<Loaded> {
        let (len, payload, check) = self.fetch(r)?;
        self.verify(r, &len, &payload, &check)?;
        decode(&payload).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "stored block record does not decode"))
    }

    /// As [`BlockReader::read`], also for a block kept in digest form, whose body then comes
    /// with the dropped proofs empty: for readers of statements and rewards, never to relay.
    pub fn read_statements(&self, r: BlockRef) -> io::Result<StoredBlock> {
        let Loaded { block, stripped } = self.read_loaded(r)?;
        if !stripped {
            return Ok(block);
        }
        let (body, stake, _) = crate::stripped::decode(&block.body).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "stored block record does not decode"))?;
        Ok(StoredBlock { body: crate::stripped::statements_body(&body, &stake), ..block })
    }

    /// The block whose record payload `r` points at, decoded and with its body digest (each
    /// proof of a full block is hashed).
    pub fn read_opened(&self, r: BlockRef) -> io::Result<Opened> {
        let (len, payload, check) = self.fetch(r)?;
        match open_record(&len, &payload) {
            Some((opened, c)) if c == check => Ok(opened),
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "stored block record fails its checksum")),
        }
    }

    /// Run `f`, which rewrites the records at the payload offsets `offsets` in place, with
    /// every read of this reader held off.
    pub(crate) fn rewriting<T>(&self, offsets: &[u64], f: impl FnOnce() -> T) -> T {
        let _write = self.gate.write().unwrap_or_else(|e| e.into_inner());
        let out = f();
        let mut checked = self.checked.lock().unwrap_or_else(|e| e.into_inner());
        for o in offsets {
            checked.remove(o);
        }
        out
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
    /// A block whose proofs were dropped only during replay, which checks none.
    fn load(&self, id: &BlockId) -> Option<(BlockBody, Vec<StakeTx>, BodyDigest)> {
        let (_, at) = self.index.get(id)?;
        let reader = BlockReader::new(File::open(&self.path).ok()?);
        let b = reader.read_opened(at).ok()?;
        (!b.stripped || crate::node::replaying()).then_some((b.body, b.stake, b.digest))
    }
}

/// Records read at once while opening, by payload bytes and by count.
const OPEN_BATCH_BYTES: u64 = 32 << 20;
const OPEN_BATCH_RECORDS: usize = 1024;

/// The length field, check and payload (up to the end of the body) of the record at `at`, if
/// it is whole.
pub(crate) fn read_raw(file: &File, at: u64, size: u64) -> Option<([u8; 8], [u8; 64], Vec<u8>)> {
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
    let payload = read_payload(file, at, len).ok()?;
    let mut check = [0u8; 64];
    read_at(file, &mut check, end).ok()?;
    Some((len_bytes, check, payload))
}

/// Whether the record whose length field is at `at` is the block a rewrite into `slot` with the
/// digest-form `payload` was made for: the same length, header and seal, in full or already in
/// digest form (a rewrite cut short leaves either).
pub(crate) fn is_rewrite_of(file: &File, at: u64, slot: u64, payload: &[u8]) -> bool {
    let Some((KIND_STRIPPED, _, seal, _, _)) = split(payload) else { return false };
    let Some(head_at) = at.checked_add(8) else { return false };
    let (mut len, mut head) = ([0u8; 8], vec![0u8; HEAD + seal.len()]);
    read_at(file, &mut len, at).is_ok()
        && u64::from_be_bytes(len) == slot
        && read_at(file, &mut head, head_at).is_ok()
        && (head[0] == KIND_BLOCK || head[0] == KIND_STRIPPED)
        && head[1..] == payload[1..head.len()]
}

/// Whole length of a record (length field, payload and check) from its length field.
fn whole(len: &[u8; 8]) -> u64 {
    8 + u64::from_be_bytes(*len) + 64
}

/// The kind and height of the record at `at` and its whole length, reading only its start.
pub(crate) fn read_head(file: &File, at: u64, size: u64) -> Option<(u8, u64, u64)> {
    let mut b = [0u8; 8 + HEAD];
    if at.checked_add(b.len() as u64)? > size {
        return None;
    }
    read_at(file, &mut b, at).ok()?;
    let len: [u8; 8] = b[..8].try_into().ok()?;
    let header = ChildHeader::from_bytes(&b[9..9 + HEADER_BYTES])?;
    let w = whole(&len);
    (u64::from_be_bytes(len) <= MAX_RECORD && at.checked_add(w)? <= size).then_some((b[8], header.height, w))
}

/// Whether a whole record that passes its check starts at `at`.
pub(crate) fn is_record(file: &File, at: u64, size: u64) -> bool {
    read_raw(file, at, size).is_some_and(|(len, check, payload)| open_record(&len, &payload).is_some_and(|(_, c)| c == check))
}

/// The kind 2 payload and check of a record with length field `len`, its body in digest form.
fn stripped_payload(header: &[u8], seal: &[u8], body: &[u8], id: &BlockId, len: u64) -> (Vec<u8>, [u8; 64]) {
    let mut p = Vec::with_capacity(HEAD + seal.len() + 8 + body.len());
    p.push(KIND_STRIPPED);
    p.extend_from_slice(header);
    p.extend_from_slice(&(seal.len() as u32).to_be_bytes());
    p.extend_from_slice(seal);
    p.extend_from_slice(&(body.len() as u64).to_be_bytes());
    let check = checksum(&len.to_be_bytes(), &p, id);
    p.extend_from_slice(body);
    (p, check)
}

/// The record at `at` rewritten in digest form, in the same space: its payload, which may be
/// shorter than the old one, and its check. `None` if the record is not a full block with
/// proofs to drop, or the digest form would not be shorter.
pub(crate) fn strip_record(file: &File, at: u64, size: u64) -> Option<(u64, Vec<u8>, [u8; 64])> {
    let (len, check, payload) = read_raw(file, at, size)?;
    let (opened, expected) = open_record(&len, &payload)?;
    if expected != check || opened.stripped || !crate::stripped::has_droppable_proofs(&opened.body, &opened.stake) {
        return None;
    }
    let lean = crate::stripped::encode(&opened.body, &opened.stake, &opened.digest);
    let id = block_id_of_digest(&opened.header.parent, opened.header.height, &opened.digest);
    let slot = u64::from_be_bytes(len);
    let (p, c) = stripped_payload(&opened.header.to_bytes(), &opened.seal, &lean, &id, slot);
    (p.len() as u64 + 64 < slot).then_some((slot, p, c))
}

/// Write a record rewritten by [`strip_record`] over the one at `at` (`slot`: its payload
/// length), then free the space after the new payload. Not synced.
pub(crate) fn overwrite(file: &File, at: u64, slot: u64, payload: &[u8], check: &[u8; 64]) -> io::Result<()> {
    if payload.len() as u64 > slot {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "rewritten record longer than its space"));
    }
    write_at(file, payload, at + 8)?;
    write_at(file, check, at + 8 + slot)?;
    punch_hole(file, at + 8 + payload.len() as u64, slot - payload.len() as u64);
    Ok(())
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
                each(at, whole(&len), block)?;
                at += whole(&len);
            }
            _ => break,
        }
    }
    Ok((at, size))
}

/// The block of the record at `at` if it passes its check, as [`scan`] reads it.
pub(crate) fn opened_at(file: &File, at: u64, size: u64) -> Option<Opened> {
    let (len, check, payload) = read_raw(file, at, size)?;
    open_record(&len, &payload).filter(|(_, expected)| *expected == check).map(|(b, _)| b)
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
/// A kind 2 payload may run on past its body (a record rewritten in place): that part is
/// ignored.
fn open_record(len: &[u8; 8], p: &[u8]) -> Option<(Opened, [u8; 64])> {
    let (kind, header, seal, head_len, body) = split(p)?;
    let header = ChildHeader::from_bytes(header)?;
    let (body, stake, digest, stripped) = match kind {
        KIND_BLOCK => {
            let (body, stake) = decode_block_body(body)?;
            let digest = BodyDigest::of(&body, &stake);
            (body, stake, digest, false)
        }
        _ => {
            let (body, stake, digest) = crate::stripped::decode(body)?;
            (body, stake, digest, true)
        }
    };
    let check = checksum(len, &p[..head_len], &block_id_of_digest(&header.parent, header.height, &digest));
    Some((Opened { header, seal: seal.to_vec(), body, stake, digest, stripped }, check))
}

/// Kind, header, seal, the length of the part the check covers, and the body of a payload.
fn split(p: &[u8]) -> Option<(u8, &[u8], &[u8], usize, &[u8])> {
    let kind = *p.first()?;
    if !(kind == KIND_BLOCK || kind == KIND_STRIPPED) || p.len() < HEAD {
        return None;
    }
    let seal_len = u32::from_be_bytes(p[HEAD - 4..HEAD].try_into().ok()?) as usize;
    let seal_end = HEAD.checked_add(seal_len).filter(|&end| end <= p.len())?;
    let (header, seal) = (&p[1..1 + HEADER_BYTES], &p[HEAD..seal_end]);
    if kind == KIND_BLOCK {
        return Some((kind, header, seal, seal_end, &p[seal_end..]));
    }
    let body_at = seal_end.checked_add(8).filter(|&end| end <= p.len())?;
    let body_len = usize::try_from(u64::from_be_bytes(p[seal_end..body_at].try_into().ok()?)).ok()?;
    let body = p.get(body_at..body_at.checked_add(body_len)?)?;
    Some((kind, header, seal, body_at, body))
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

fn decode(p: &[u8]) -> Option<Loaded> {
    let (kind, header, seal, _, body) = split(p)?;
    Some(Loaded { block: StoredBlock { header: header.to_vec(), seal: seal.to_vec(), body: body.to_vec() }, stripped: kind == KIND_STRIPPED })
}

impl BlockStore {
    /// Open (creating if absent). Returns the stored blocks in order and whether a torn final
    /// record was truncated. Holds every block in memory: tests and tools; z0d uses
    /// [`BlockStore::open_with`].
    pub fn open(path: &Path) -> Result<(Self, Vec<StoredBlock>, bool), StoreError> {
        let mut blocks = Vec::new();
        let (store, truncated) = Self::open_with(path, |_, b| {
            let body = if b.stripped { crate::stripped::encode(&b.body, &b.stake, &b.digest) } else { z0_ledger::encode_block_body(&b.body, &b.stake) };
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
        crate::prune::recover(path).map_err(io)?;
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
                next += whole(&r.0);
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
            for ((end, len, _, check), o) in raw.iter().zip(opened) {
                match o {
                    Some((block, expected)) if expected == *check => {
                        each(BlockRef { offset: at + 8, len: u64::from_be_bytes(*len) }, block)?;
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

    #[cfg(target_os = "linux")]
    #[test]
    fn a_rewritten_record_gives_its_bytes_back_and_a_copy_gets_them_back_again() {
        let path = std::env::temp_dir().join(format!("z0store-holes-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let (mut store, _, _) = BlockStore::open(&path).unwrap();
        let refs: Vec<BlockRef> = (1..=4).map(|n| store.append(&block(n, 1 << 20)).unwrap()).collect();
        drop(store);
        let file = OpenOptions::new().read(true).write(true).open(&path).unwrap();
        let size = file.metadata().unwrap().len();
        let before = allocated(&file).unwrap();
        for r in &refs {
            let (slot, payload, check) = strip_record(&file, r.offset - 8, size).unwrap();
            overwrite(&file, r.offset - 8, slot, &payload, &check).unwrap();
        }
        file.sync_all().unwrap();
        let after = allocated(&file).unwrap();
        assert_eq!(file.metadata().unwrap().len(), size, "the file keeps its length");
        assert!(before - after > 3 << 20, "allocated {before} -> {after}");
        // A copy made without holes holds the unused bytes again.
        let (_, _, payload) = read_raw(&file, refs[0].offset - 8, size).unwrap();
        write_at(&file, &vec![0u8; (1 << 20) - 1000], refs[0].offset + payload.len() as u64).unwrap();
        file.sync_all().unwrap();
        let filled = allocated(&file).unwrap();
        assert!(filled - after > 1 << 19, "allocated {after} -> {filled}");
        let unused = reclaim(&file, refs[0].offset - 8, size).unwrap();
        assert!(unused > (1 << 20) - 4096, "unused {unused}");
        assert_eq!(reclaim(&file, refs[0].offset - 8 + whole(&(refs[0].len.to_be_bytes())), size), Some(reclaim(&file, refs[1].offset - 8, size).unwrap()));
        file.sync_all().unwrap();
        assert!(allocated(&file).unwrap() <= after + 4096);
        let (store, blocks, truncated) = BlockStore::open(&path).unwrap();
        assert!(!truncated && blocks.len() == 4);
        assert!(store.reader().read_loaded(refs[0]).unwrap().stripped);
        assert_eq!(store.reader().read_statements(refs[3]).unwrap().header, block(4, 1 << 20).header);
        drop(store);
        std::fs::remove_file(&path).unwrap();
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
        assert!(*store.unsynced.lock().unwrap_or_else(|e| e.into_inner()));
        let (rb, second) = store.append_unsynced(&record(&b)).unwrap();
        // Either handle syncs what is owed; the other then has nothing to do.
        second.run().unwrap();
        assert!(!*store.unsynced.lock().unwrap_or_else(|e| e.into_inner()));
        first.run().unwrap();
        drop(store);
        let (_, blocks, truncated) = BlockStore::open(&path).unwrap();
        assert!(!truncated);
        assert_eq!(blocks, vec![a, b]);
        assert_eq!((ra.len, rb.offset), (encode(&block(1, 300)).len() as u64, ra.offset + ra.len + 64 + 8));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_record_rewritten_in_digest_form_keeps_its_place_and_its_id() {
        let path = std::env::temp_dir().join(format!("z0store-strip-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let (mut store, _, _) = BlockStore::open(&path).unwrap();
        let (a, b, c) = (block(1, 300_000), block(2, 40), block(3, 200_000));
        let refs: Vec<BlockRef> = [&a, &b, &c].iter().map(|x| store.append(x).unwrap()).collect();
        let reader = store.reader();
        assert!(reader.read(refs[0]).is_ok());
        let file = File::open(&path).unwrap();
        let size = file.metadata().unwrap().len();
        let (slot, payload, check) = strip_record(&file, refs[0].offset - 8, size).unwrap();
        assert_eq!(slot, refs[0].len);
        assert!(strip_record(&file, refs[1].offset - 8, size).is_none(), "a digest form that is not shorter is not written");
        let w = OpenOptions::new().write(true).open(&path).unwrap();
        reader.rewriting(&[refs[0].offset], || overwrite(&w, refs[0].offset - 8, slot, &payload, &check)).unwrap();
        let digest = |x: &StoredBlock| {
            let (body, stake) = decode_block_body(&x.body).unwrap();
            BodyDigest::of(&body, &stake)
        };
        assert_eq!(reader.read(refs[0]).unwrap_err().kind(), io::ErrorKind::NotFound);
        assert!(reader.read_loaded(refs[0]).unwrap().stripped);
        let opened = reader.read_opened(refs[0]).unwrap();
        assert!(opened.stripped && opened.body.payments[0].proof.is_empty());
        assert_eq!(opened.digest, digest(&a));
        assert_eq!(reader.read(refs[2]).unwrap(), c);
        // A synced block in digest form is appended as such.
        let id = block_id_of_digest(&opened.header.parent, opened.header.height, &opened.digest);
        let lean = crate::stripped::encode(&opened.body, &opened.stake, &opened.digest);
        let rd = store.append_unsynced(&Record::stripped(&a.header, &a.seal, &lean, &id)).unwrap().0;
        store.sync().unwrap();
        assert_eq!(reader.read_loaded(rd).unwrap().block.body, lean);
        drop(store);
        let mut seen = vec![];
        let (_, truncated) = BlockStore::open_with(&path, |r, o| {
            seen.push((r, o.stripped, o.digest));
            Ok::<(), StoreError>(())
        })
        .unwrap();
        assert!(!truncated);
        assert_eq!(seen[..3], [(refs[0], true, digest(&a)), (refs[1], false, digest(&b)), (refs[2], false, digest(&c))]);
        assert_eq!(seen.len(), 4);
        assert_eq!(scan(&path, |_, _, _| Ok(())).unwrap().0, size + Record::stripped(&a.header, &a.seal, &lean, &id).bytes.len() as u64);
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
