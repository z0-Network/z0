//! The verifier's preprocessed commitments (`wire::Prep`), cached on disk per shape.
//!
//! Rebuilding one costs seconds and hundreds of MB per shape. The cache file holds the tree in
//! the layout of this build (`PrepTree::write_cache`) and a SHA3-512 over it; the codeword and
//! the traces are then read in place from the mapped file. A file that is missing, damaged,
//! written by another build or for another key is rebuilt from the AIRs and written again.

use std::{
    fs::File,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant, SystemTime},
};
#[cfg(feature = "pqzk")]
use std::{
    io::{BufWriter, Write},
    sync::Arc,
};

use openvm_stark_backend::{keygen::types::MultiStarkVerifyingKey, AirRef};
#[cfg(feature = "pqzk")]
use openvm_stark_backend::StarkEngine;
use sha3::{Digest, Sha3_512};

use crate::{
    verifier::{ShapeVerifier, VerifyError},
    wire::Prep,
    Engine, SC,
};

const CHUNK: u64 = 32 << 20;
const THREADS: u64 = 4;

#[cfg(unix)]
fn read_at(f: &File, buf: &mut [u8], at: u64) -> std::io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(f, buf, at)
}

#[cfg(windows)]
fn read_at(f: &File, mut buf: &mut [u8], mut at: u64) -> std::io::Result<()> {
    while !buf.is_empty() {
        match std::os::windows::fs::FileExt::seek_read(f, buf, at)? {
            0 => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            n => {
                buf = &mut buf[n..];
                at += n as u64;
            }
        }
    }
    Ok(())
}

/// SHA3-512 over the SHA3-512 of each 32 MiB piece of `f[..len]`, pieces hashed on a few threads.
fn digest(f: &File, len: u64) -> std::io::Result<[u8; 64]> {
    let pieces = len.div_ceil(CHUNK);
    let parts: Vec<std::io::Result<Vec<[u8; 64]>>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..THREADS.min(pieces.max(1)))
            .map(|t| {
                s.spawn(move || {
                    let mut buf = vec![0u8; CHUNK as usize];
                    let mut out = vec![];
                    for i in (t..pieces).step_by(THREADS as usize) {
                        let n = (len - i * CHUNK).min(CHUNK) as usize;
                        read_at(f, &mut buf[..n], i * CHUNK)?;
                        out.push(Sha3_512::digest(&buf[..n]).into());
                    }
                    Ok(out)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap_or_else(|_| Err(std::io::Error::other("hash thread")))).collect()
    });
    let mut per_thread = parts.into_iter().collect::<std::io::Result<Vec<_>>>()?;
    let mut h = Sha3_512::new();
    h.update(b"z0.prep-cache.v1");
    h.update(len.to_le_bytes());
    for i in 0..pieces {
        let t = (i % THREADS) as usize;
        h.update(per_thread[t].remove(0));
    }
    Ok(h.finalize().into())
}

/// The length of the tree in `f` when the file matches its checksum.
fn checked(f: &File) -> Result<u64, String> {
    let len = f.metadata().map_err(|e| e.to_string())?.len().checked_sub(64).ok_or("too short")?;
    let mut sum = [0u8; 64];
    read_at(f, &mut sum, len).map_err(|e| e.to_string())?;
    if digest(f, len).map_err(|e| e.to_string())? != sum {
        return Err("checksum failed".into());
    }
    Ok(len)
}

/// Whether the cache file `path` still matches its checksum.
pub fn intact(path: &Path) -> bool {
    File::open(path).map_err(|e| e.to_string()).and_then(|f| checked(&f)).is_ok()
}

/// The cached tree of `path` for `vk`, or why it cannot be used.
#[cfg(feature = "pqzk")]
pub fn read(engine: &Engine, vk: &MultiStarkVerifyingKey<SC>, path: &Path) -> Result<Prep, String> {
    let f = File::open(path).map_err(|e| e.to_string())?;
    let len = checked(&f)?;
    // SAFETY: the file is private to this node. A change after the check above makes proofs
    // fail their Merkle check against it; the verifier then finds the file changed, rebuilds
    // the tree from the AIRs and checks the proof again (`Rebuild`).
    let map = unsafe { memmap2::Mmap::map(&f) }.map_err(|e| e.to_string())?;
    let len = usize::try_from(len).map_err(|_| "too long")?;
    Prep::from_cache(engine.config(), vk, Arc::new(map), len)
}

/// Write `prep` to `path` (via a temporary file, synced, then renamed).
#[cfg(feature = "pqzk")]
pub fn write(prep: &Prep, path: &Path) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    let f = File::create(&tmp)?;
    let mut w = BufWriter::with_capacity(4 << 20, f);
    prep.write_cache(&mut w)?;
    let mut f = w.into_inner().map_err(|e| e.into_error())?;
    f.sync_data()?;
    let len = f.metadata()?.len();
    let sum = digest(&File::open(&tmp)?, len)?;
    f.write_all(&sum)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)
}

/// The tree of `vk` from the cache file `path`, else rebuilt from `airs()` and cached.
pub fn load_or_build(
    engine: &Engine,
    vk: &MultiStarkVerifyingKey<SC>,
    airs: impl FnOnce() -> Result<Vec<AirRef<SC>>, String>,
    path: &Path,
) -> Result<Option<Prep>, String> {
    #[cfg(not(feature = "pqzk"))]
    {
        // The upstream build has no prep tree to cache.
        let _ = (engine, vk, airs, path);
        Ok(None)
    }
    #[cfg(feature = "pqzk")]
    load_or_build_inner(engine, vk, airs, path)
}

#[cfg(feature = "pqzk")]
fn load_or_build_inner(
    engine: &Engine,
    vk: &MultiStarkVerifyingKey<SC>,
    airs: impl FnOnce() -> Result<Vec<AirRef<SC>>, String>,
    path: &Path,
) -> Result<Option<Prep>, String> {
    match read(engine, vk, path) {
        Ok(prep) => return Ok(Some(prep)),
        Err(why) if path.exists() => eprintln!("verifier cache {}: {why}; rebuilding it", path.display()),
        Err(_) => {}
    }
    let Some(prep) = Prep::from_airs(engine.config(), vk, &airs()?)? else {
        return Ok(None);
    };
    match write(&prep, path).map_err(|e| e.to_string()).and_then(|_| read(engine, vk, path)) {
        Ok(cached) => Ok(Some(cached)),
        Err(e) => {
            eprintln!("verifier cache {}: not written ({e}); keeping the tree in memory", path.display());
            Ok(Some(prep))
        }
    }
}

/// A tree read from the cache file `file`. When a proof fails against it and the file no longer
/// matches its checksum, the tree is rebuilt from the AIRs once and the proof checked again. A
/// proof that is simply wrong leaves the mapped tree in place.
pub struct Rebuild {
    airs: Box<dyn Fn() -> Result<Vec<AirRef<SC>>, String> + Send + Sync>,
    file: PathBuf,
    tree: OnceLock<Result<Option<Prep>, String>>,
    /// When the file was last hashed, and its modification time then.
    hashed: Mutex<Option<(Instant, Option<SystemTime>)>>,
}

/// An unchanged file is hashed again at most this often while proofs keep failing.
const REHASH: Duration = Duration::from_secs(60);

impl Rebuild {
    pub fn new(airs: impl Fn() -> Result<Vec<AirRef<SC>>, String> + Send + Sync + 'static, file: &Path) -> Self {
        Self { airs: Box::new(airs), file: file.to_path_buf(), tree: OnceLock::new(), hashed: Mutex::new(None) }
    }

    /// Whether the tree was rebuilt.
    pub fn rebuilt(&self) -> bool {
        self.tree.get().is_some()
    }

    /// `verify` against the tree of `inner` (or the rebuilt one); `what` names it in the log.
    pub fn verify(
        &self,
        inner: &ShapeVerifier,
        what: &str,
        verify: impl Fn(Option<&Prep>) -> Result<(), VerifyError>,
    ) -> Result<(), VerifyError> {
        if let Some(Ok(prep)) = self.tree.get() {
            return verify(prep.as_ref());
        }
        let first = verify(inner.prep.as_ref());
        let Err(VerifyError::Proof(_)) = first else {
            return first;
        };
        if !self.changed() {
            return first;
        }
        let tree = self.tree.get_or_init(|| {
            eprintln!("{what}: the cached tree {} changed; rebuilding it", self.file.display());
            (self.airs)().and_then(|airs| crate::wire::prep_tree(&inner.engine, &inner.vk, &airs))
        });
        match tree {
            Ok(prep) => verify(prep.as_ref()),
            Err(_) => first,
        }
    }

    fn changed(&self) -> bool {
        let modified = std::fs::metadata(&self.file).and_then(|m| m.modified()).ok();
        let mut hashed = self.hashed.lock().unwrap_or_else(|e| e.into_inner());
        if hashed.is_some_and(|(at, m)| m == modified && at.elapsed() < REHASH) {
            return false;
        }
        *hashed = Some((Instant::now(), modified));
        !intact(&self.file)
    }
}
