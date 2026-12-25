//! Per-height data below the reorganization horizon, on disk.
//!
//! A [`Column`] is a file of fixed-size records, each followed by 8 check bytes (SHA3-256 of a
//! tag, the record index and the record), read through a small page cache. A [`KeyIndex`] maps a
//! 64-byte key to the record that holds it: an open-addressing table split in generations of
//! doubling size, so it grows without ever being rehashed. Slots only point at candidates; the
//! key is always compared with the record itself, and a slot that points past the end of the
//! column (left over from a truncation) is ignored.
//!
//! Neither file is crash safe by itself: they are synced before a checkpoint records their
//! lengths, and opened again truncated to those lengths, or rebuilt from the block store.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use sha3::{Digest, Sha3_256};

pub(crate) const CHECK: usize = 8;
const PAGE: usize = 64 * 1024;
const PAGES: usize = 64;
const SLOT: usize = 16;
const SLOT_PAGE: usize = 4096;
const SLOT_PAGES: usize = 256;
/// Values of generation 0; generation g holds `BASE << g` values in twice as many slots.
const BASE: u64 = 4096;
const INDEX_HEAD: u64 = 32;
const INDEX_MAGIC: &[u8; 8] = b"z0keyix1";

#[cfg(unix)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    let mut done = 0;
    while done < buf.len() {
        match file.read_at(&mut buf[done..], offset + done as u64)? {
            0 => break,
            n => done += n,
        }
    }
    Ok(done)
}

#[cfg(windows)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::windows::fs::FileExt;
    let mut done = 0;
    while done < buf.len() {
        match file.seek_read(&mut buf[done..], offset + done as u64)? {
            0 => break,
            n => done += n,
        }
    }
    Ok(done)
}

#[cfg(unix)]
fn write_at(file: &File, buf: &[u8], offset: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::write_all_at(file, buf, offset)
}

#[cfg(windows)]
fn write_at(file: &File, mut buf: &[u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file.seek_write(buf, offset)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short write"));
        }
        buf = &buf[n..];
        offset += n as u64;
    }
    Ok(())
}

fn corrupt(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("archive: {what}"))
}

/// Least recently used pages of one file.
struct Pages {
    map: HashMap<u64, (Arc<Vec<u8>>, u64)>,
    tick: u64,
    cap: usize,
}

impl Pages {
    fn new(cap: usize) -> Self {
        Self { map: HashMap::new(), tick: 0, cap }
    }

    fn get(&mut self, page: u64) -> Option<Arc<Vec<u8>>> {
        self.tick += 1;
        let tick = self.tick;
        self.map.get_mut(&page).map(|(p, t)| {
            *t = tick;
            p.clone()
        })
    }

    fn put(&mut self, page: u64, bytes: Arc<Vec<u8>>) {
        if self.map.len() >= self.cap {
            if let Some(old) = self.map.iter().min_by_key(|(_, (_, t))| *t).map(|(k, _)| *k) {
                self.map.remove(&old);
            }
        }
        self.tick += 1;
        self.map.insert(page, (bytes, self.tick));
    }

    fn bytes(&self) -> usize {
        self.map.values().map(|(p, _)| p.len()).sum()
    }
}

fn open_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)
}

pub struct Column {
    file: File,
    tag: &'static [u8],
    width: usize,
    len: u64,
    pages: Mutex<Pages>,
}

impl Column {
    pub fn open(path: &Path, tag: &'static [u8], width: usize) -> io::Result<Self> {
        let file = open_file(path)?;
        let stride = (width + CHECK) as u64;
        let len = file.metadata()?.len() / stride;
        Ok(Self { file, tag, width, len, pages: Mutex::new(Pages::new(PAGES)) })
    }

    fn stride(&self) -> usize {
        self.width + CHECK
    }

    fn per_page(&self) -> u64 {
        (PAGE / self.stride()).max(1) as u64
    }

    fn check(&self, index: u64, record: &[u8]) -> [u8; CHECK] {
        let mut h = Sha3_256::new();
        h.update(self.tag);
        h.update(index.to_le_bytes());
        h.update(record);
        h.finalize()[..CHECK].try_into().expect("check bytes")
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn push(&mut self, record: &[u8]) -> io::Result<u64> {
        if record.len() != self.width {
            return Err(corrupt("record of the wrong size"));
        }
        let index = self.len;
        let mut bytes = Vec::with_capacity(self.stride());
        bytes.extend_from_slice(record);
        bytes.extend_from_slice(&self.check(index, record));
        write_at(&self.file, &bytes, index * self.stride() as u64)?;
        self.len += 1;
        self.lock().map.remove(&(index / self.per_page()));
        Ok(index)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Pages> {
        self.pages.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Record `index`, checked.
    pub fn get(&self, index: u64) -> io::Result<Vec<u8>> {
        if index >= self.len {
            return Err(corrupt("record past the end"));
        }
        let per = self.per_page();
        let page = index / per;
        let cached = self.lock().get(page);
        let bytes = match cached {
            Some(p) => p,
            None => {
                let first = page * per;
                let count = per.min(self.len - first) as usize;
                let mut buf = vec![0u8; count * self.stride()];
                if read_at(&self.file, &mut buf, first * self.stride() as u64)? != buf.len() {
                    return Err(corrupt("short column file"));
                }
                let p = Arc::new(buf);
                // a page is cached only once it is full: appends never change it then
                if count as u64 == per {
                    self.lock().put(page, p.clone());
                }
                p
            }
        };
        let at = ((index - page * per) as usize) * self.stride();
        let (record, check) = bytes[at..at + self.stride()].split_at(self.width);
        if check != self.check(index, record) {
            return Err(corrupt("record check failed"));
        }
        Ok(record.to_vec())
    }

    pub fn truncate(&mut self, len: u64) -> io::Result<()> {
        if len < self.len {
            self.file.set_len(len * self.stride() as u64)?;
            self.len = len;
            self.lock().map.clear();
        }
        Ok(())
    }

    pub fn sync(&self) -> io::Result<()> {
        self.file.sync_data()
    }

    pub fn cache_bytes(&self) -> usize {
        self.lock().bytes()
    }
}

/// Generation of value `v`, and its first value.
/// Low 48 bits of the second word of a slot: record number + 1; the high 16 bits check the slot.
const VALUE_MASK: u64 = (1 << 48) - 1;

fn generation(v: u64) -> (u32, u64) {
    let g = 63 - (v / BASE + 1).leading_zeros();
    (g, BASE * ((1u64 << g) - 1))
}

pub struct KeyIndex {
    file: File,
    salt: [u8; 16],
    pages: Mutex<Pages>,
}

impl KeyIndex {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = open_file(path)?;
        let mut head = [0u8; INDEX_HEAD as usize];
        let n = read_at(&file, &mut head, 0)?;
        let salt = if n == head.len() && &head[..8] == INDEX_MAGIC {
            head[8..24].try_into().expect("salt")
        } else if n == 0 {
            let mut salt = [0u8; 16];
            getrandom::fill(&mut salt).map_err(|_| io::Error::other("no entropy for the index salt"))?;
            head[..8].copy_from_slice(INDEX_MAGIC);
            head[8..24].copy_from_slice(&salt);
            write_at(&file, &head, 0)?;
            salt
        } else {
            return Err(corrupt("not a key index"));
        };
        Ok(Self { file, salt, pages: Mutex::new(Pages::new(SLOT_PAGES)) })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Pages> {
        self.pages.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn start(&self, key: &[u8], g: u32) -> u64 {
        let mut h = Sha3_256::new();
        h.update(self.salt);
        h.update(g.to_le_bytes());
        h.update(key);
        u64::from_le_bytes(h.finalize()[..8].try_into().expect("8 bytes"))
    }

    fn tag(key: &[u8]) -> u64 {
        u64::from_le_bytes(key[..8].try_into().expect("key of at least 8 bytes"))
    }

    /// (tag, value + 1) of slot `slot` (absolute, over every generation).
    fn slot(&self, slot: u64) -> io::Result<(u64, u64)> {
        let at = slot * SLOT as u64;
        let page = at / SLOT_PAGE as u64;
        let cached = self.lock().get(page);
        let bytes = match cached {
            Some(p) => p,
            None => {
                let mut buf = vec![0u8; SLOT_PAGE];
                read_at(&self.file, &mut buf, INDEX_HEAD + page * SLOT_PAGE as u64)?;
                let p = Arc::new(buf);
                self.lock().put(page, p.clone());
                p
            }
        };
        let o = (at % SLOT_PAGE as u64) as usize;
        let word = |i: usize| u64::from_le_bytes(bytes[o + i..o + i + 8].try_into().expect("8 bytes"));
        let (tag, word) = (word(0), word(8));
        let v = word & VALUE_MASK;
        match (tag, word) {
            (0, 0) => Ok((0, 0)),
            _ if v != 0 && word >> 48 == self.slot_check(slot, tag, v) => Ok((tag, v)),
            _ => Err(corrupt("key index slot fails its check")),
        }
    }

    fn slot_check(&self, slot: u64, tag: u64, v: u64) -> u64 {
        let mut h = Sha3_256::new();
        h.update(self.salt);
        h.update(slot.to_le_bytes());
        h.update(tag.to_le_bytes());
        h.update(v.to_le_bytes());
        u64::from(u16::from_le_bytes(h.finalize()[..2].try_into().expect("2 bytes")))
    }

    fn set_slot(&self, slot: u64, tag: u64, value: u64) -> io::Result<()> {
        let v = value + 1;
        if v > VALUE_MASK {
            return Err(corrupt("key index value out of range"));
        }
        let mut b = [0u8; SLOT];
        b[..8].copy_from_slice(&tag.to_le_bytes());
        b[8..].copy_from_slice(&(self.slot_check(slot, tag, v) << 48 | v).to_le_bytes());
        let at = slot * SLOT as u64;
        write_at(&self.file, &b, INDEX_HEAD + at)?;
        self.lock().map.remove(&(at / SLOT_PAGE as u64));
        Ok(())
    }

    /// Slots of generation `g`: (first slot, count).
    fn span(g: u32) -> (u64, u64) {
        (2 * BASE * ((1u64 << g) - 1), 2 * BASE << g)
    }

    /// Record that the key of column record `value` is `key`. `live`: records in the column
    /// before this one (slots at or past it are free).
    pub fn insert(&self, key: &[u8], value: u64, live: u64) -> io::Result<()> {
        let (g, _) = generation(value);
        let (first, count) = Self::span(g);
        let mut i = self.start(key, g) % count;
        for _ in 0..count {
            let (_, v) = self.slot(first + i)?;
            if v == 0 || v - 1 >= live {
                return self.set_slot(first + i, Self::tag(key), value);
            }
            i = (i + 1) % count;
        }
        Err(corrupt("key index generation full"))
    }

    /// The record among the first `live` whose key is `key`; `matches(v)` compares the key with
    /// record `v`.
    pub fn find(&self, key: &[u8], live: u64, matches: impl Fn(u64) -> io::Result<bool>) -> io::Result<Option<u64>> {
        if live == 0 {
            return Ok(None);
        }
        let (last, _) = generation(live - 1);
        let tag = Self::tag(key);
        for g in 0..=last {
            let (first, count) = Self::span(g);
            let mut i = self.start(key, g) % count;
            for _ in 0..count {
                let (t, v) = self.slot(first + i)?;
                if v == 0 {
                    break;
                }
                if v - 1 < live && t == tag && matches(v - 1)? {
                    return Ok(Some(v - 1));
                }
                i = (i + 1) % count;
            }
        }
        Ok(None)
    }

    pub fn sync(&self) -> io::Result<()> {
        self.file.sync_data()
    }

    pub fn cache_bytes(&self) -> usize {
        self.lock().bytes()
    }
}

/// A column with an index over the 64-byte key at the start of each record.
pub struct Keyed {
    pub column: Column,
    index: KeyIndex,
}

impl Keyed {
    pub fn open(dir: &Path, name: &str, tag: &'static [u8], width: usize) -> io::Result<Self> {
        let column = Column::open(&dir.join(format!("{name}.col")), tag, width)?;
        let index = KeyIndex::open(&dir.join(format!("{name}.idx")))?;
        Ok(Self { column, index })
    }

    pub fn len(&self) -> u64 {
        self.column.len()
    }

    pub fn is_empty(&self) -> bool {
        self.column.is_empty()
    }

    pub fn push(&mut self, record: &[u8]) -> io::Result<u64> {
        let live = self.column.len();
        let index = self.column.push(record)?;
        self.index.insert(&record[..64], index, live)?;
        Ok(index)
    }

    pub fn find(&self, key: &[u8; 64]) -> io::Result<Option<u64>> {
        self.index.find(key, self.column.len(), |v| Ok(self.column.get(v)?[..64] == key[..]))
    }

    pub fn get(&self, index: u64) -> io::Result<Vec<u8>> {
        self.column.get(index)
    }

    pub fn truncate(&mut self, len: u64) -> io::Result<()> {
        self.column.truncate(len)
    }

    pub fn sync(&self) -> io::Result<()> {
        self.column.sync()?;
        self.index.sync()
    }

    pub fn cache_bytes(&self) -> usize {
        self.column.cache_bytes() + self.index.cache_bytes()
    }
}

/// Remove the archive files of `dir` (a full replay rebuilds them).
pub fn clear(dir: &Path) -> io::Result<()> {
    match std::fs::read_dir(dir) {
        Ok(entries) => {
            for e in entries {
                let p: PathBuf = e?.path();
                if p.extension().is_some_and(|x| x == "col" || x == "idx") {
                    std::fs::remove_file(p)?;
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("z0-archive-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn key(i: u64) -> [u8; 64] {
        let mut k = [0u8; 64];
        let h = Sha3_256::digest(i.to_le_bytes());
        k[..32].copy_from_slice(&h);
        k[32..40].copy_from_slice(&i.to_le_bytes());
        k
    }

    #[test]
    fn records_are_found_by_key_across_generations() {
        let d = dir("keys");
        let mut k = Keyed::open(&d, "k", b"test", 72).unwrap();
        let n = 3 * BASE + 17;
        for i in 0..n {
            let mut r = key(i).to_vec();
            r.extend_from_slice(&i.to_le_bytes());
            assert_eq!(k.push(&r).unwrap(), i);
        }
        for i in (0..n).step_by(7) {
            assert_eq!(k.find(&key(i)).unwrap(), Some(i));
            assert_eq!(k.get(i).unwrap()[64..], i.to_le_bytes());
        }
        assert_eq!(k.find(&key(n)).unwrap(), None);
        // a key sharing the tag of another is told apart by the record
        let mut twin = key(5);
        twin[63] ^= 1;
        assert_eq!(k.find(&twin).unwrap(), None);
        drop(k);
        let mut k = Keyed::open(&d, "k", b"test", 72).unwrap();
        assert_eq!(k.len(), n);
        k.truncate(BASE + 3).unwrap();
        assert_eq!(k.find(&key(BASE + 2)).unwrap(), Some(BASE + 2));
        assert_eq!(k.find(&key(BASE + 3)).unwrap(), None);
        assert_eq!(k.find(&key(2 * BASE)).unwrap(), None);
        // other keys take the truncated places
        for i in BASE + 3..2 * BASE {
            let mut r = key(i + n).to_vec();
            r.extend_from_slice(&i.to_le_bytes());
            k.push(&r).unwrap();
        }
        assert_eq!(k.find(&key(BASE + 3)).unwrap(), None);
        assert_eq!(k.find(&key(BASE + 3 + n)).unwrap(), Some(BASE + 3));
        assert_eq!(k.find(&key(7)).unwrap(), Some(7));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_changed_byte_is_refused() {
        let d = dir("flip");
        let mut c = Column::open(&d.join("c.col"), b"test", 10).unwrap();
        for i in 0..100u8 {
            c.push(&[i; 10]).unwrap();
        }
        assert_eq!(c.get(42).unwrap(), vec![42; 10]);
        drop(c);
        let path = d.join("c.col");
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[42 * 18 + 3] ^= 1;
        std::fs::write(&path, bytes).unwrap();
        let c = Column::open(&path, b"test", 10).unwrap();
        assert!(c.get(42).is_err());
        assert_eq!(c.get(41).unwrap(), vec![41; 10]);
        // a record moved to another place fails its check too
        let mut bytes = std::fs::read(&path).unwrap();
        let (a, b) = (bytes[0..18].to_vec(), bytes[18..36].to_vec());
        bytes[0..18].copy_from_slice(&b);
        bytes[18..36].copy_from_slice(&a);
        std::fs::write(&path, bytes).unwrap();
        let c = Column::open(&path, b"test", 10).unwrap();
        assert!(c.get(0).is_err() && c.get(1).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_damaged_index_slot_is_an_error_not_a_miss() {
        let d = dir("slot");
        let mut k = Keyed::open(&d, "k", b"test", 64).unwrap();
        for i in 0..200 {
            k.push(&key(i)).unwrap();
        }
        drop(k);
        let path = d.join("k.idx");
        let mut bytes = std::fs::read(&path).unwrap();
        let used: Vec<usize> = (0..(bytes.len() - INDEX_HEAD as usize) / SLOT)
            .map(|i| INDEX_HEAD as usize + i * SLOT)
            .filter(|&at| bytes[at..at + SLOT].iter().any(|&b| b != 0))
            .collect();
        assert_eq!(used.len(), 200);
        for (n, &at) in used.iter().take(20).enumerate() {
            bytes[at + n % SLOT] ^= 1 << (n % 8);
        }
        std::fs::write(&path, bytes).unwrap();
        let k = Keyed::open(&d, "k", b"test", 64).unwrap();
        let mut errors = 0;
        for i in 0..200 {
            match k.find(&key(i)) {
                Ok(found) => assert_eq!(found, Some(i)),
                Err(_) => errors += 1,
            }
        }
        assert!(errors >= 20, "{errors} lookups refused");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn generations_cover_every_value() {
        assert_eq!(generation(0), (0, 0));
        assert_eq!(generation(BASE - 1), (0, 0));
        assert_eq!(generation(BASE), (1, BASE));
        assert_eq!(generation(3 * BASE - 1), (1, BASE));
        assert_eq!(generation(3 * BASE), (2, 3 * BASE));
        for v in [0, 1, BASE, 5 * BASE, 1 << 40] {
            let (g, first) = generation(v);
            assert!(v >= first && v < first + (BASE << g));
        }
    }
}
