//! Catching up from several peers at once. One peer names the ids of the blocks ahead
//! (`Chain`), and every peer that has them is asked for a different part with `GetBlocks`, which
//! all releases answer. Blocks that arrive early wait here until the chain reaches them.
//!
//! The list only decides what is asked from whom. Each block is checked in full when it
//! connects, so a wrong list costs time and nothing else.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

use z0_ledger::BlockId;

/// Ids in one `Chain` answer.
pub const MAX_CHAIN: usize = 2000;
/// Blocks behind from which a node downloads from several peers.
pub const MIN_BEHIND: u64 = 8;
/// Bytes held or asked for ahead of the chain at most.
const WINDOW_BYTES: usize = 64 * 1024 * 1024;
/// After this long another peer is asked for the same blocks, if the chain waits for them.
const SLOW_ANSWER: Duration = Duration::from_secs(15);
/// A peer that answers nothing for this long is not asked again in this download.
const NO_ANSWER: Duration = Duration::from_secs(120);
/// A download that connects no block for this long is given up.
const STALLED: Duration = Duration::from_secs(300);

/// How far above a block a peer no longer has it is asked next.
const PRUNED_STEP: u64 = 64;
/// Proofs are checked this many blocks ahead of the chain.
const CHECK_AHEAD: u64 = 32;
/// Blocks to connect before a block whose proofs refer to later ones is tried again.
const CHECK_AGAIN: u64 = 4;

struct Ask {
    start: u64,
    at: Instant,
}

struct Held<K, B> {
    from: K,
    bytes: usize,
    /// None while its proofs are being checked.
    block: Option<B>,
    /// Whether its proofs were checked; if they could not be yet, the tip at the last try.
    checked: Result<(), u64>,
}

pub struct Download<K, B> {
    /// Height of `ids[0]`, and the block before it.
    base: u64,
    parent: BlockId,
    ids: Vec<BlockId>,
    height_of: HashMap<BlockId, u64>,
    /// The next height to connect.
    next: u64,
    /// The block at `next` was taken and is being connected.
    connecting: bool,
    held: BTreeMap<u64, Held<K, B>>,
    held_bytes: usize,
    asked: HashMap<K, Ask>,
    /// The lowest height worth asking a peer for, once it had nothing below.
    lacks: HashMap<K, u64>,
    /// Peers that gave nothing usable.
    out: HashSet<K>,
    /// Blocks and bytes of an answer, averaged over the last ones.
    answer_blocks: f64,
    answer_bytes: f64,
    progress: Instant,
}

impl<K: Copy + Eq + std::hash::Hash, B> Download<K, B> {
    /// `ids` follow `parent`, the tip, which is at height `base - 1`. None if an id repeats.
    pub fn new(base: u64, parent: BlockId, ids: Vec<BlockId>, batch_bytes: usize, now: Instant) -> Option<Self> {
        let height_of: HashMap<_, _> = ids.iter().enumerate().map(|(i, id)| (*id, base + i as u64)).collect();
        if ids.is_empty() || height_of.len() != ids.len() {
            return None;
        }
        Some(Self {
            base,
            parent,
            ids,
            height_of,
            next: base,
            connecting: false,
            held: BTreeMap::new(),
            held_bytes: 0,
            asked: HashMap::new(),
            lacks: HashMap::new(),
            out: HashSet::new(),
            answer_blocks: 1.0,
            answer_bytes: batch_bytes as f64,
            progress: now,
        })
    }

    fn end(&self) -> u64 {
        self.base + self.ids.len() as u64
    }

    pub fn is_done(&self) -> bool {
        self.next >= self.end()
    }

    pub fn is_stalled(&self, now: Instant) -> bool {
        now.duration_since(self.progress) > STALLED
    }

    /// Whether the next block is here or being connected.
    pub fn is_fed(&self) -> bool {
        self.connecting || self.held.contains_key(&self.next)
    }

    pub fn is_asked(&self, peer: K) -> bool {
        self.asked.contains_key(&peer)
    }

    /// The block to name in a `GetBlocks` to `peer`, which holds the blocks `from..=to`; None
    /// while there is nothing to ask it for.
    pub fn ask(&mut self, peer: K, from: u64, to: u64, now: Instant) -> Option<BlockId> {
        if self.out.contains(&peer) {
            return None;
        }
        if let Some(a) = self.asked.get(&peer) {
            if now.duration_since(a.at) > NO_ANSWER {
                self.asked.remove(&peer);
                self.out.insert(peer);
            }
            return None;
        }
        let from = from.max(self.lacks.get(&peer).copied().unwrap_or(0));
        let span = (self.answer_blocks as u64).max(1);
        let first = self.next + u64::from(self.connecting);
        let covered: Vec<u64> = self.asked.values().filter(|a| a.start > first || now.duration_since(a.at) < SLOW_ANSWER).map(|a| a.start).collect();
        let start = (first.max(from)..self.end().min(to.saturating_add(1)))
            .find(|h| !self.held.contains_key(h) && !covered.iter().any(|s| (*s..s + span).contains(h)))?;
        // The block the chain waits for is always asked for; the rest only while there is room.
        let ahead = self.held_bytes + ((covered.len() + 1) as f64 * self.answer_bytes) as usize;
        if start > first && ahead > WINDOW_BYTES {
            return None;
        }
        self.asked.insert(peer, Ask { start, at: now });
        let i = (start - self.base) as usize;
        Some(if i == 0 { self.parent } else { self.ids[i - 1] })
    }

    /// Take `peer`'s blocks (id, size, block). False if they are not an answer to this
    /// download.
    pub fn answer(&mut self, peer: K, blocks: Vec<(BlockId, usize, B)>) -> bool {
        let Some(start) = self.asked.get(&peer).map(|a| a.start) else { return false };
        let asked = self.ids[(start - self.base) as usize];
        let (count, bytes) = (blocks.len(), blocks.iter().map(|(_, n, _)| n).sum::<usize>());
        let (mut first, mut known) = (false, false);
        for (id, bytes, block) in blocks {
            let Some(&h) = self.height_of.get(&id) else { continue };
            known = true;
            first |= id == asked;
            if h >= self.next + u64::from(self.connecting) && !self.held.contains_key(&h) {
                self.held_bytes += bytes;
                self.held.insert(h, Held { from: peer, bytes, block: Some(block), checked: Err(0) });
            }
        }
        if first {
            self.answer_blocks += (count as f64 - self.answer_blocks) / 4.0;
            self.answer_bytes += (bytes as f64 - self.answer_bytes) / 4.0;
        } else if count == 0 {
            self.lacks.insert(peer, start + PRUNED_STEP);
        } else if !known {
            self.out.insert(peer);
        }
        // Blocks from elsewhere on the list answer an earlier request: the open one still comes.
        if first || !known {
            self.asked.remove(&peer);
        }
        true
    }

    /// The next block of the chain if it is here, and the peer it came from.
    pub fn take(&mut self) -> Option<(K, B)> {
        let block = self.held.get_mut(&self.next)?.block.take()?;
        let held = self.held.remove(&self.next)?;
        self.held_bytes -= held.bytes;
        self.connecting = true;
        Some((held.from, block))
    }

    /// A block near its turn whose proofs can be checked now, after the one the chain waits
    /// for. It goes back with `checked`.
    pub fn to_check(&mut self) -> Option<(u64, B)> {
        let next = self.next;
        let (h, held) = self
            .held
            .range_mut(next + 1..=next + CHECK_AHEAD)
            .find(|(_, held)| held.block.is_some() && held.checked.is_err_and(|at| next >= at + CHECK_AGAIN))?;
        Some((*h, held.block.take()?))
    }

    pub fn checked(&mut self, height: u64, block: B, done: bool) {
        if let Some(held) = self.held.get_mut(&height).filter(|h| h.block.is_none()) {
            held.block = Some(block);
            held.checked = if done { Ok(()) } else { Err(self.next) };
        }
    }

    /// The block last taken is on the chain.
    pub fn connected(&mut self, now: Instant) {
        self.next += 1;
        self.connecting = false;
        self.progress = now;
    }

    /// The block last taken was refused: it is asked for again from another peer.
    pub fn refused(&mut self, peer: K) {
        self.connecting = false;
        self.gone(peer);
        self.out.insert(peer);
        let (next, held) = (self.next, std::mem::take(&mut self.held));
        self.held = held.into_iter().filter(|(h, b)| *h > next && b.from != peer).collect();
        self.held_bytes = self.held.values().map(|b| b.bytes).sum();
    }

    pub fn gone(&mut self, peer: K) {
        self.asked.remove(&peer);
    }

    /// Whether none of `peers` can be asked and no answer is on its way.
    pub fn is_out_of_peers(&self, mut peers: impl Iterator<Item = K>) -> bool {
        self.asked.is_empty() && !self.held.contains_key(&self.next) && peers.all(|p| self.out.contains(&p))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u64) -> BlockId {
        let mut b = [0; 64];
        b[..8].copy_from_slice(&n.to_be_bytes());
        b
    }

    fn list(from: u64, n: u64, now: Instant) -> Download<u8, u64> {
        Download::new(from, id(from - 1), (from..from + n).map(id).collect(), 1000, now).unwrap()
    }

    fn blocks(r: std::ops::Range<u64>) -> Vec<(BlockId, usize, u64)> {
        r.map(|h| (id(h), 1000, h)).collect()
    }

    #[test]
    fn peers_get_different_blocks_and_they_connect_in_order() {
        let now = Instant::now();
        let mut d = list(11, 4, now);
        assert_eq!(d.ask(1, 0, 100, now), Some(id(10)));
        assert_eq!(d.ask(2, 0, 100, now), Some(id(11)));
        assert_eq!(d.ask(1, 0, 100, now), None, "one request per peer");
        assert!(d.answer(2, blocks(12..13)));
        assert!(d.take().is_none());
        assert!(d.answer(1, blocks(11..12)));
        for h in 11..13 {
            assert_eq!(d.take().unwrap().1, h);
            assert_eq!(d.ask(4, 0, h, now), None, "a block being connected is not asked for again");
            d.connected(now);
        }
        assert!(!d.is_done());
        assert_eq!(d.ask(1, 0, 13, now), Some(id(12)));
        assert_eq!(d.ask(2, 0, 13, now), None, "the peer does not have block 14");
        assert_eq!(d.ask(3, 14, 100, now), Some(id(13)));
    }

    #[test]
    fn a_slow_peer_is_helped_and_a_silent_one_left() {
        let now = Instant::now();
        let mut d = list(1, 1, now);
        assert!(d.ask(1, 0, 9, now).is_some());
        assert!(d.ask(2, 0, 9, now).is_none());
        let later = now + SLOW_ANSWER;
        assert!(d.ask(2, 0, 9, later).is_some());
        let last = now + NO_ANSWER + Duration::from_secs(1);
        assert!(d.ask(1, 0, 9, last).is_none());
        assert!(d.out.contains(&1));
        assert!(d.is_stalled(now + STALLED + Duration::from_secs(1)));
    }

    #[test]
    fn a_refused_block_comes_from_another_peer() {
        let now = Instant::now();
        let mut d = list(1, 3, now);
        d.ask(1, 0, 9, now);
        assert!(d.answer(1, blocks(1..4)));
        d.take().unwrap();
        d.refused(1);
        assert_eq!(d.held_bytes, 0);
        assert!(d.ask(1, 0, 9, now).is_none());
        assert!(d.ask(2, 0, 9, now).is_some());
        assert!(!d.is_out_of_peers([1, 2].into_iter()));
        assert!(d.answer(2, vec![(id(99), 1, 99)]), "another branch");
        assert!(d.is_out_of_peers([1, 2].into_iter()));
    }

    #[test]
    fn proofs_are_checked_before_their_turn() {
        let now = Instant::now();
        let mut d = list(100, 6, now);
        d.ask(1, 0, 200, now);
        d.answer(1, blocks(100..106));
        let (h, b) = d.to_check().unwrap();
        assert_eq!((h, b), (101, 101), "the next block is connected, not checked ahead");
        assert_eq!(d.to_check().unwrap().0, 102);
        d.checked(102, 102, false);
        assert_eq!(d.to_check().unwrap().0, 103, "102 waits for later blocks");
        assert_eq!(d.take().unwrap().1, 100);
        d.connected(now);
        assert!(d.take().is_none(), "101 is still being checked");
        d.checked(101, 101, true);
        assert_eq!(d.take().unwrap().1, 101);
        d.connected(now);
        assert_eq!(d.take().unwrap().1, 102);
    }

    #[test]
    fn blocks_ahead_are_bounded() {
        let now = Instant::now();
        let mut d = list(1, 100, now);
        d.answer_bytes = WINDOW_BYTES as f64 / 4.0;
        let asked = (0..50u8).filter(|p| d.ask(*p, 0, 200, now).is_some()).count();
        assert_eq!(asked, 4);
        assert!(!d.answer(60, blocks(1..2)), "never asked");
        assert!(Download::<u8, u64>::new(1, id(0), vec![id(1), id(1)], 1, now).is_none());
    }
}
