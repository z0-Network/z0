//! The statements index: for each stored block its header and its body in digest form
//! (`crate::stripped`), in a file next to the block store, so `getblocks` and `getstatements`
//! read a few kilobytes a block instead of the whole block, and digest-form blocks are served
//! to new nodes without hashing their proofs again.
//!
//! Entries are appended as blocks are stored; [`fill`] adds those of best-chain blocks stored
//! before, and a read that finds none adds it. The file is a cache: an entry that fails its
//! check, or names another block than the one stored at its offset, is not used, and a torn
//! tail is cut when the file is opened. Opening reads the fixed part of each entry and only the
//! last entry in full; the others are checked when they are read. A file that does not start
//! with [`MAGIC`] was written by an earlier release: it is emptied and filled again.
//!
//! File: `MAGIC | entry ...`.
//! Entry: `offset u64 | id [64] | len u32 | header and body [len] | SHA3-256 of the rest`.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::{Mutex, RwLock};

use sha3::{Digest, Sha3_256};
use z0_ledger::BlockId;
use z0_mining::header::HEADER_BYTES;

use crate::node::{lock_node, Node};
use crate::store::{BlockReader, BlockRef};

pub const INDEX_FILE: &str = "blocks.z0.statements";
pub const MAGIC: &[u8; 16] = b"z0.statements.v3";
const FIXED: usize = 8 + 64 + 4;
const CHECK: usize = 32;
const MAX_ENTRY: u32 = 64 << 20;

pub struct StatementsIndex {
    file: Mutex<(File, u64)>,
    read: File,
    /// Record offset -> where its entry starts and its length.
    at: RwLock<HashMap<u64, (u64, u32)>>,
}

fn check(fixed: &[u8], data: &[u8]) -> [u8; CHECK] {
    let mut h = Sha3_256::new();
    h.update(b"z0.node.statements.v1");
    h.update(fixed);
    h.update(data);
    h.finalize().into()
}

impl StatementsIndex {
    /// Open the index of the data directory `dir`, creating it if absent.
    pub fn open(dir: &Path) -> io::Result<Self> {
        let path = dir.join(INDEX_FILE);
        let mut file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&path)?;
        let mut magic = [0u8; MAGIC.len()];
        if file.read_exact(&mut magic).is_err() || magic != *MAGIC {
            file.set_len(0)?;
            file.seek(SeekFrom::Start(0))?;
            file.write_all(MAGIC)?;
        }
        let size = file.metadata()?.len();
        let (at, end) = scan(&file, size)?;
        if end != size {
            file.set_len(end)?;
        }
        file.seek(SeekFrom::Start(end))?;
        let read = File::open(&path)?;
        Ok(Self { file: Mutex::new((file, end)), read, at: RwLock::new(at) })
    }

    /// Bytes of the entry for the record at `offset`, if there is one.
    pub fn len_of(&self, offset: u64) -> Option<usize> {
        self.at.read().unwrap_or_else(|e| e.into_inner()).get(&offset).map(|(_, len)| *len as usize)
    }

    /// The header and statements body (`crate::stripped::statements_body`) of block `id`,
    /// stored at `offset`.
    pub fn get(&self, offset: u64, id: &BlockId) -> Option<(Vec<u8>, Vec<u8>)> {
        let (header, body) = self.digest_form(offset, id)?;
        let (statements, _) = crate::stripped::split(&body)?;
        Some((header, statements.to_vec()))
    }

    /// The header and digest-form body of block `id`, stored at `offset`.
    pub fn digest_form(&self, offset: u64, id: &BlockId) -> Option<(Vec<u8>, Vec<u8>)> {
        let (pos, len) = *self.at.read().unwrap_or_else(|e| e.into_inner()).get(&offset)?;
        let mut buf = vec![0u8; FIXED + len as usize + CHECK];
        crate::store::read_at(&self.read, &mut buf, pos).ok()?;
        let (fixed, rest) = buf.split_at(FIXED);
        let (data, c) = rest.split_at(len as usize);
        if fixed[8..72] != id[..] || c != check(fixed, data) || data.len() < HEADER_BYTES {
            return None;
        }
        Some((data[..HEADER_BYTES].to_vec(), data[HEADER_BYTES..].to_vec()))
    }

    /// Add the entry of block `id` stored at `offset`, `body` in digest form.
    pub fn put(&self, offset: u64, id: &BlockId, header: &[u8], body: &[u8]) -> io::Result<()> {
        let len = header.len() + body.len();
        if header.len() != HEADER_BYTES || len > MAX_ENTRY as usize || crate::stripped::split(body).is_none() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a block header and body"));
        }
        let mut entry = Vec::with_capacity(FIXED + len + CHECK);
        entry.extend_from_slice(&offset.to_be_bytes());
        entry.extend_from_slice(id);
        entry.extend_from_slice(&(len as u32).to_be_bytes());
        entry.extend_from_slice(header);
        entry.extend_from_slice(body);
        let c = check(&entry[..FIXED], &entry[FIXED..]);
        entry.extend_from_slice(&c);
        let mut f = self.file.lock().unwrap_or_else(|e| e.into_inner());
        let pos = f.1;
        if let Err(e) = f.0.write_all(&entry) {
            // Whatever part was written is cut when the file is next opened.
            let _ = f.0.set_len(pos).and_then(|_| f.0.seek(SeekFrom::Start(pos)).map(drop));
            return Err(e);
        }
        f.1 += entry.len() as u64;
        self.at.write().unwrap_or_else(|e| e.into_inner()).insert(offset, (pos, len as u32));
        Ok(())
    }
}

/// Where each entry starts and its length, by record offset, and where the entries end. Appends
/// are cut short only at the end, so only the last entry is checked here.
fn scan(file: &File, size: u64) -> io::Result<(HashMap<u64, (u64, u32)>, u64)> {
    let (mut at, mut pos, mut last) = (HashMap::new(), MAGIC.len() as u64, None);
    let mut fixed = [0u8; FIXED];
    while pos + FIXED as u64 <= size {
        crate::store::read_at(file, &mut fixed, pos)?;
        let len = u32::from_be_bytes(fixed[72..76].try_into().expect("four bytes"));
        let end = pos + (FIXED + len as usize + CHECK) as u64;
        if len > MAX_ENTRY || end > size {
            break;
        }
        let offset = u64::from_be_bytes(fixed[..8].try_into().expect("eight bytes"));
        last = Some((pos, offset, len, at.insert(offset, (pos, len))));
        pos = end;
    }
    if let Some((start, offset, len, before)) = last {
        let mut entry = vec![0u8; FIXED + len as usize + CHECK];
        crate::store::read_at(file, &mut entry, start)?;
        let (fixed, rest) = entry.split_at(FIXED);
        let (data, c) = rest.split_at(len as usize);
        if c != check(fixed, data) {
            match before {
                Some(b) => at.insert(offset, b),
                None => at.remove(&offset),
            };
            pos = start;
        }
    }
    Ok((at, pos))
}

/// Add the missing entries of the best chain's blocks, reading the blocks without the node lock.
/// Returns how many were added.
pub fn fill(node: &Mutex<Node>) -> io::Result<usize> {
    let (index, reader) = {
        let n = lock_node(&node);
        (n.statements_index(), n.block_reader())
    };
    let (mut from, mut added) = (1u64, 0usize);
    loop {
        let refs: Vec<_> = {
            let n = lock_node(&node);
            (from..=n.height()).take(256).filter_map(|h| n.best_ref_at(h)).collect()
        };
        if refs.is_empty() {
            return Ok(added);
        }
        from += refs.len() as u64;
        for (id, r) in refs {
            if index.digest_form(r.offset, &id).is_some() {
                continue;
            }
            let (header, body) = entry(&reader, r)?;
            index.put(r.offset, &id, &header, &body)?;
            added += 1;
        }
    }
}

/// The header and digest-form body of the block stored at `r`, read from the store.
pub fn entry(reader: &BlockReader, r: BlockRef) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let o = reader.read_opened(r)?;
    Ok((o.header.to_bytes().to_vec(), crate::stripped::encode(&o.body, &o.stake, &o.digest)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_are_found_by_offset_and_id_and_a_torn_tail_is_cut() {
        let dir = std::env::temp_dir().join(format!("z0-statements-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let header = [3u8; HEADER_BYTES];
        let body = |b: &[u8]| [&[0u8; 8][..], b].concat();
        {
            let index = StatementsIndex::open(&dir).unwrap();
            index.put(16, &[1; 64], &header, &body(b"first")).unwrap();
            index.put(900, &[2; 64], &header, &body(b"second")).unwrap();
            assert!(index.put(17, &[1; 64], &header, b"first").is_err(), "not in digest form");
            assert_eq!(index.get(16, &[1; 64]), Some((header.to_vec(), b"first".to_vec())));
            assert_eq!(index.get(16, &[2; 64]), None, "another block at that offset");
            assert_eq!(index.digest_form(900, &[2; 64]), Some((header.to_vec(), body(b"second"))));
            assert_eq!(index.len_of(900), Some(HEADER_BYTES + 14));
        }
        let path = dir.join(INDEX_FILE);
        let full = std::fs::metadata(&path).unwrap().len();
        let f = OpenOptions::new().write(true).open(&path).unwrap();
        f.set_len(full - 5).unwrap();
        let index = StatementsIndex::open(&dir).unwrap();
        assert!(index.get(16, &[1; 64]).is_some());
        assert_eq!(index.get(900, &[2; 64]), None);
        index.put(900, &[2; 64], &header, &body(b"again")).unwrap();
        drop(index);
        let index = StatementsIndex::open(&dir).unwrap();
        assert_eq!(index.get(900, &[2; 64]).map(|(_, b)| b), Some(b"again".to_vec()));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
