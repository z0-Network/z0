//! Chain snapshots: the main chain's first blocks as one block store file, for a new node to
//! start from instead of downloading every block from its peers.
//!
//! A snapshot holds the blocks 1 to n of the checkpointed main chain in height order
//! ([`crate::node::assumed_valid`]) and nothing else, which [`verify`] checks record by record,
//! so a file from any source can be used. Placed as `blocks.z0` in a new data directory it is
//! replayed on start like the node's own store, and the blocks after it come from peers.
//!
//! A snapshot may hold blocks in digest form (`crate::stripped`): a pruned store's blocks
//! always, and every block when exported with `digest_form`. Nodes before digest-form
//! blocks cannot read such a file.

use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

use z0_ledger::block_id_of_digest;

use crate::node::{assumed_valid, checkpoint_height};
use crate::store::{self, Record, MAGIC};

/// Write the main chain's blocks 1 to `height` from the block store `from` to `out`. The store
/// is only read, so the store of a running node can be used. With `digest_form` every block
/// is written without its payment and stake proofs.
pub fn export(from: &Path, out: &Path, height: u64, digest_form: bool) -> Result<(), String> {
    if height == 0 || height > checkpoint_height() {
        return Err(format!("the height must be 1 to {}", checkpoint_height()));
    }
    let mut at: Vec<Option<(u64, u64)>> = vec![None; height as usize];
    store::scan(from, |offset, len, b| {
        let h = b.header.height;
        if (1..=height).contains(&h) && assumed_valid(h, &block_id_of_digest(&b.header.parent, h, &b.digest)) {
            at[(h - 1) as usize].get_or_insert((offset, len));
        }
        Ok(())
    })?;
    if let Some(i) = at.iter().position(Option::is_none) {
        return Err(format!("block {} is not in the store", i + 1));
    }
    let io = |e: std::io::Error| e.to_string();
    let mut src = File::open(from).map_err(io)?;
    let size = src.metadata().map_err(io)?.len();
    let tmp = out.with_extension("tmp");
    let mut w = BufWriter::new(File::create(&tmp).map_err(io)?);
    w.write_all(MAGIC).map_err(io)?;
    let mut buf = Vec::new();
    for (offset, len) in at.into_iter().flatten() {
        let (kind, _, _) = store::read_head(&src, offset, size).ok_or("the store changed while it was read")?;
        if digest_form || kind == store::KIND_STRIPPED {
            let b = store::opened_at(&src, offset, size).ok_or("the store changed while it was read")?;
            if b.stripped || crate::stripped::has_droppable_proofs(&b.body, &b.stake) {
                let id = block_id_of_digest(&b.header.parent, b.header.height, &b.digest);
                let body = crate::stripped::encode(&b.body, &b.stake, &b.digest);
                w.write_all(Record::stripped(&b.header.to_bytes(), &b.seal, &body, &id).as_bytes()).map_err(io)?;
                continue;
            }
        }
        buf.resize(len as usize, 0);
        src.seek(SeekFrom::Start(offset)).map_err(io)?;
        src.read_exact(&mut buf).map_err(io)?;
        w.write_all(&buf).map_err(io)?;
    }
    w.into_inner().map_err(|e| e.to_string())?.sync_all().map_err(io)?;
    std::fs::rename(&tmp, out).map_err(io)
}

/// Check that the file at `path` is a snapshot and return the height it reaches.
pub fn verify(path: &Path) -> Result<u64, String> {
    let mut next = 1u64;
    let (end, size) = store::scan(path, |_, _, b| {
        let h = b.header.height;
        if h != next || !assumed_valid(h, &block_id_of_digest(&b.header.parent, h, &b.digest)) {
            return Err(format!("the block after height {} is not on the main chain", next - 1));
        }
        next += 1;
        Ok(())
    })?;
    if end != size {
        return Err(format!("damaged after height {}", next - 1));
    }
    if next == 1 {
        return Err("no blocks".into());
    }
    Ok(next - 1)
}

/// Verify the snapshot at `file` and make it the block store of the data directory `dir`,
/// which must not have one yet. Returns the height it reaches.
pub fn install(file: &Path, dir: &Path) -> Result<u64, String> {
    let height = verify(file)?;
    let blocks = dir.join("blocks.z0");
    if blocks.exists() {
        return Err("the node already has a block store".into());
    }
    std::fs::rename(file, &blocks).map_err(|e| e.to_string())?;
    Ok(height)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_what_is_not_a_snapshot() {
        let dir = std::env::temp_dir().join(format!("z0-snapshot-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("s.z0");
        std::fs::write(&f, MAGIC).unwrap();
        assert_eq!(verify(&f), Err("no blocks".into()));
        std::fs::write(&f, b"something else").unwrap();
        assert!(verify(&f).is_err());
        assert!(export(&f, &dir.join("o.z0"), checkpoint_height() + 1, false).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
