//! The explorer's small local history store.
//!
//! z0d answers questions about the chain as it is now. Charts and "last 24 hours" figures need
//! one line per recent block and a periodic snapshot of the totals, so the explorer keeps both:
//! in memory, and (when a file is configured) in a JSON lines file that it replays at start.
//!
//! Lines: `{"b": {block}}`, `{"s": {snapshot}}`, `{"rewind": height}` (a reorg: forget blocks at
//! and above that height). Only public chain data is stored: nothing here is private.

use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use serde_json::{json, Value};


/// One best-chain block, as `getblocksummary` reports it.
#[derive(Clone, Debug, PartialEq)]
pub struct BlockRec {
    pub height: u64,
    pub id: String,
    pub time: u64,
    /// `sha256d`, `scrypt`, `qpow`; `None` for genesis.
    pub family: Option<String>,
    pub payments: u64,
    pub stake: u64,
    pub size: u64,
    pub fees: u64,
    /// The miner note amount (`miner`); `None` in records of an older explorer.
    pub miner: Option<u64>,
    /// Big-endian hex target, when the node reports one (`target_hex`; an older z0d has none).
    pub target: Option<String>,
    /// Ids of the block's payments (public), so a payment id can be searched.
    pub payment_ids: Vec<String>,
}

impl BlockRec {
    pub fn to_json(&self) -> Value {
        json!({"h": self.height, "id": self.id, "t": self.time, "f": self.family, "p": self.payments, "s": self.stake, "z": self.size, "fee": self.fees, "m": self.miner, "tg": self.target, "pids": self.payment_ids})
    }

    pub fn from_json(v: &Value) -> Option<Self> {
        Some(Self {
            height: v["h"].as_u64()?,
            id: v["id"].as_str()?.to_string(),
            time: v["t"].as_u64()?,
            family: v["f"].as_str().map(str::to_string),
            payments: v["p"].as_u64().unwrap_or(0),
            stake: v["s"].as_u64().unwrap_or(0),
            size: v["z"].as_u64().unwrap_or(0),
            fees: v["fee"].as_u64().unwrap_or(0),
            miner: v["m"].as_u64(),
            target: v["tg"].as_str().map(str::to_string),
            payment_ids: v["pids"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default(),
        })
    }
}

/// Totals at one moment (public figures only).
#[derive(Clone, Debug, PartialEq)]
pub struct Snapshot {
    pub time: u64,
    pub height: u64,
    pub finalized: u64,
    pub mempool: u64,
    pub eligible_weight: u64,
    pub bonds: u64,
    pub issued: u64,
    pub burned: u64,
}

impl Snapshot {
    pub fn to_json(&self) -> Value {
        json!({"t": self.time, "h": self.height, "fin": self.finalized, "mp": self.mempool, "w": self.eligible_weight, "bonds": self.bonds, "iss": self.issued, "burn": self.burned})
    }

    pub fn from_json(v: &Value) -> Option<Self> {
        Some(Self {
            time: v["t"].as_u64()?,
            height: v["h"].as_u64()?,
            finalized: v["fin"].as_u64().unwrap_or(0),
            mempool: v["mp"].as_u64().unwrap_or(0),
            eligible_weight: v["w"].as_u64().unwrap_or(0),
            bonds: v["bonds"].as_u64().unwrap_or(0),
            issued: v["iss"].as_u64().unwrap_or(0),
            burned: v["burn"].as_u64().unwrap_or(0),
        })
    }
}

#[derive(Default)]
pub struct History {
    blocks: VecDeque<BlockRec>,
    snapshots: VecDeque<Snapshot>,
    payment_index: HashMap<String, u64>,
    file: Option<PathBuf>,
}

impl History {
    /// In memory only.
    pub fn memory() -> Self {
        Self::default()
    }

    /// Replay `path` (missing = empty) and append to it from now on. The file is rewritten
    /// compactly when the replay dropped lines (rewinds or records beyond the limits).
    pub fn open(path: &Path) -> std::io::Result<Self> {
        let mut h = Self::default();
        let mut lines = 0usize;
        if let Ok(f) = std::fs::File::open(path) {
            for line in std::io::BufReader::new(f).lines() {
                let line = line?;
                lines += 1;
                // A torn last line (crash while appending) is skipped.
                let Ok(v) = serde_json::from_str::<Value>(&line) else { continue };
                if let Some(b) = v.get("b").and_then(BlockRec::from_json) {
                    h.push_block_mem(b);
                } else if let Some(s) = v.get("s").and_then(Snapshot::from_json) {
                    h.push_snapshot_mem(s);
                } else if let Some(r) = v.get("rewind").and_then(Value::as_u64) {
                    h.rewind_mem(r);
                }
            }
        }
        h.file = Some(path.to_path_buf());
        if lines != h.blocks.len() + h.snapshots.len() {
            h.rewrite()?;
        }
        Ok(h)
    }

    fn rewrite(&self) -> std::io::Result<()> {
        let Some(path) = &self.file else { return Ok(()) };
        let tmp = path.with_extension("tmp");
        {
            let mut w = std::io::BufWriter::new(std::fs::File::create(&tmp)?);
            for b in &self.blocks {
                writeln!(w, "{}", json!({"b": b.to_json()}))?;
            }
            for s in &self.snapshots {
                writeln!(w, "{}", json!({"s": s.to_json()}))?;
            }
            w.flush()?;
        }
        std::fs::rename(tmp, path)
    }

    fn append(&self, line: &Value) {
        let Some(path) = &self.file else { return };
        // History is a convenience: a full disk must not stop the explorer.
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{line}");
        }
    }

    fn push_block_mem(&mut self, b: BlockRec) {
        // Blocks are contiguous and ascending; anything else restarts the window.
        if let Some(last) = self.blocks.back() {
            if b.height != last.height + 1 {
                self.rewind_mem(0);
            }
        }
        for id in &b.payment_ids {
            self.payment_index.insert(id.clone(), b.height);
        }
        self.blocks.push_back(b);
        while self.blocks.len() > crate::config::current().max_blocks {
            if let Some(old) = self.blocks.pop_front() {
                for id in &old.payment_ids {
                    self.payment_index.remove(id);
                }
            }
        }
    }

    fn push_snapshot_mem(&mut self, s: Snapshot) {
        self.snapshots.push_back(s);
        while self.snapshots.len() > crate::config::current().max_snapshots {
            self.snapshots.pop_front();
        }
    }

    fn rewind_mem(&mut self, height: u64) {
        while self.blocks.back().is_some_and(|b| b.height >= height) {
            if let Some(gone) = self.blocks.pop_back() {
                for id in &gone.payment_ids {
                    self.payment_index.remove(id);
                }
            }
        }
    }

    pub fn push_block(&mut self, b: BlockRec) {
        self.append(&json!({"b": b.to_json()}));
        self.push_block_mem(b);
    }

    pub fn push_snapshot(&mut self, s: Snapshot) {
        self.append(&json!({"s": s.to_json()}));
        self.push_snapshot_mem(s);
    }

    /// Forget blocks at and above `height` (a reorg).
    pub fn rewind(&mut self, height: u64) {
        if self.blocks.back().is_some_and(|b| b.height >= height) {
            self.append(&json!({"rewind": height}));
            self.rewind_mem(height);
        }
    }

    pub fn last(&self) -> Option<&BlockRec> {
        self.blocks.back()
    }

    pub fn first(&self) -> Option<&BlockRec> {
        self.blocks.front()
    }

    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    pub fn blocks(&self) -> impl DoubleEndedIterator<Item = &BlockRec> {
        self.blocks.iter()
    }

    /// Blocks with `time >= since`, oldest first (block times are near-monotonic; the scan stops
    /// at the first older block from the tip).
    pub fn blocks_since(&self, since: u64) -> Vec<&BlockRec> {
        let mut v: Vec<&BlockRec> = self.blocks.iter().rev().take_while(|b| b.time >= since).collect();
        v.reverse();
        v
    }

    pub fn last_n(&self, n: usize) -> Vec<&BlockRec> {
        let mut v: Vec<&BlockRec> = self.blocks.iter().rev().take(n).collect();
        v.reverse();
        v
    }

    pub fn snapshots(&self) -> impl DoubleEndedIterator<Item = &Snapshot> {
        self.snapshots.iter()
    }

    pub fn last_snapshot(&self) -> Option<&Snapshot> {
        self.snapshots.back()
    }

    /// The height of the block that carries payment `id`, within the kept window.
    pub fn payment_height(&self, id: &str) -> Option<u64> {
        self.payment_index.get(id).copied()
    }

    /// The newest payments in the window: (payment id, height, block time).
    pub fn latest_payments(&self, n: usize) -> Vec<(String, u64, u64)> {
        let mut out = Vec::new();
        for b in self.blocks.iter().rev() {
            for id in b.payment_ids.iter().rev() {
                if out.len() == n {
                    return out;
                }
                out.push((id.clone(), b.height, b.time));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(h: u64) -> BlockRec {
        BlockRec { height: h, id: format!("{h:0128x}"), time: 1000 + 30 * h, family: Some("sha256d".into()), payments: 1, stake: 0, size: 900, fees: 5, miner: None, target: None, payment_ids: vec![format!("{:0128x}", h + 1000)] }
    }

    #[test]
    fn file_round_trip_with_rewind_and_torn_line() {
        let path = std::env::temp_dir().join(format!("z0explorer-history-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let mut h = History::open(&path).unwrap();
            for i in 1..=10 {
                h.push_block(rec(i));
            }
            h.push_snapshot(Snapshot { time: 5, height: 10, finalized: 8, mempool: 2, eligible_weight: 7, bonds: 1, issued: 9, burned: 0 });
            h.rewind(8);
            assert_eq!(h.last().unwrap().height, 7);
            h.push_block(rec(8));
            assert_eq!(h.payment_height(&format!("{:0128x}", 1009)), None, "rewound payments leave the index");
        }
        // A torn last line is ignored.
        std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(b"{\"b\": {\"h\": 9").unwrap();
        let h = History::open(&path).unwrap();
        assert_eq!((h.len(), h.last().unwrap().height, h.snapshots().count()), (8, 8, 1));
        assert_eq!(h.payment_height(&format!("{:0128x}", 1003)), Some(3));
        assert_eq!(h.latest_payments(2)[0].1, 8);
        assert_eq!(h.blocks_since(1000 + 30 * 7).len(), 2);
        // The replay compacted the file: exactly one line per kept record.
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 9);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_gap_restarts_the_window() {
        let mut h = History::memory();
        h.push_block(rec(1));
        h.push_block(rec(2));
        h.push_block(rec(50));
        assert_eq!((h.len(), h.first().unwrap().height), (1, 50));
    }
}
