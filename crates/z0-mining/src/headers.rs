//! The header rules that need no block body and no ledger: version, family, height, time,
//! the expected target, the proof of work and the fork-choice score.
//!
//! `Chain::submit_block` applies them to every block. A client that follows headers only (a
//! light wallet) applies the same functions to a header chain of its own, so both sides hold
//! a header to the same rules. What these functions do not see: the body's validity, the
//! treasury rule, parent anchoring, registry updates and checkpoints.

use std::cmp::Ordering;

use z0_ledger::BlockId;

use crate::auxpow::PowHash;
use crate::big::U320;
use crate::chain::{ChainError, Seal};
use crate::header::{ChildHeader, HEADER_VERSION};
use crate::parents::ProofFamily;
use crate::work::{
    block_weight, check_time, expected_target, family_min_time, next_reference, reference_time, states_after_block, work, FamilyState, TimeCheck,
    WorkParams, SHARE_LIMIT, SHARE_WINDOW,
};

/// What the rules read of a block's ancestry, that block inclusive.
#[derive(Clone, Copy, Debug)]
pub struct Ancestry<'a> {
    pub height: u64,
    pub time: u64,
    pub families: &'a [FamilyState],
    pub family_work: &'a [U320],
    pub references: &'a [U320],
    /// Family index of the block (0 at the genesis).
    pub family: usize,
    /// Family indexes of the latest blocks, this block last, at most `SHARE_WINDOW - 1`
    /// (empty at the genesis).
    pub recent: &'a [u8],
    pub score: U320,
}

/// The ancestry values after one more block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Advance {
    pub families: Vec<FamilyState>,
    pub family_work: Vec<U320>,
    pub references: Vec<U320>,
    pub recent: Vec<u8>,
    pub weight: U320,
    pub score: U320,
}

/// Version, family, height, time rules and the target of `header` on `parent`: the family's
/// ASERT value at the block's reference time (`work::reference_time`).
/// `predecessor_times`: up to 11 header times ending with the parent's, newest first.
/// Returns the family index and the target the header must carry and meet.
pub fn check_header(
    work_params: &WorkParams,
    parent: &Ancestry<'_>,
    predecessor_times: &[u64],
    header: &ChildHeader,
    seal_family: ProofFamily,
    local_utc: u64,
) -> Result<(usize, U320), ChainError> {
    if header.version != HEADER_VERSION {
        return Err(ChainError::BadVersion);
    }
    let fam = header.family as usize;
    let family = work_params.families.get(fam).ok_or(ChainError::BadFamily)?.family;
    if seal_family != family {
        return Err(ChainError::SealFamilyMismatch);
    }
    if parent.height.checked_add(1) != Some(header.height) {
        return Err(ChainError::BadHeight);
    }
    match check_time(header.time, predecessor_times, local_utc, work_params.future_limit) {
        TimeCheck::Ok => {}
        TimeCheck::NotAfterMedian => return Err(ChainError::TimeNotAfterMedian),
        TimeCheck::Deferred => return Err(ChainError::Deferred),
    }
    if family_min_time(work_params, parent.families, parent.time, fam, header.height).is_some_and(|min| header.time < min) {
        return Err(ChainError::FamilySpacing);
    }
    let target = expected_target(work_params, fam, parent.families, reference_time(work_params, parent.time, header.time));
    if header.target_value() != target {
        return Err(ChainError::WrongTarget);
    }
    Ok((fam, target))
}

/// The proof of work: the seal commits to this header and meets `target`.
pub fn check_seal(work_params: &WorkParams, header: &ChildHeader, seal: &Seal, target: &U320) -> Result<(), ChainError> {
    let commitment = header.aux_hash();
    match seal {
        Seal::AuxPow(a) => a.check(&commitment, work_params.aux_chain_id, target).map_err(ChainError::AuxPow),
        Seal::Qpow(q) => q.check(&commitment, &target.to_be_bytes().unwrap()).map_err(ChainError::Qpow),
        Seal::ScryptAuxPow(a) => a.check_with(&commitment, work_params.aux_chain_id, target, PowHash::Scrypt).map_err(ChainError::AuxPow),
    }
}

/// Schedules, work and score after `header` (family index `fam`, checked `target`) on `parent`.
/// A block weighs a quarter while its family holds more than `SHARE_LIMIT` of the latest
/// `SHARE_WINDOW` blocks, this one included.
pub fn advance(work_params: &WorkParams, parent: &Ancestry<'_>, header: &ChildHeader, fam: usize, target: U320) -> Result<Advance, ChainError> {
    let mut family_work = parent.family_work.to_vec();
    family_work[fam] = family_work[fam].checked_add(work(target)).ok_or(ChainError::WorkOverflow)?;
    if family_work.iter().try_fold(U320::ZERO, |a, w| a.checked_add(*w)).is_none() {
        return Err(ChainError::WorkOverflow);
    }
    let families = states_after_block(work_params, parent.families, parent.time, fam, header.time, header.height);
    let mut references = parent.references.to_vec();
    references[fam] = next_reference(references[fam], work(target));
    let crowded = parent.recent.iter().filter(|f| usize::from(**f) == fam).count() + 1 > SHARE_LIMIT;
    let weight = block_weight(&references, fam, work(target), crowded).ok_or(ChainError::WorkOverflow)?;
    let score = parent.score.checked_add(weight).ok_or(ChainError::WorkOverflow)?;
    let keep = parent.recent.len().min(SHARE_WINDOW - 2);
    let mut recent = parent.recent[parent.recent.len() - keep..].to_vec();
    recent.push(fam as u8);
    Ok(Advance { families, family_work, references, recent, weight, score })
}

/// Tie rank of a block: from the tie rank height, a QPoW block ranks by the Quantus height its
/// seal builds on; every other block is 0. That height is the miner's own claim on a dev network
/// without a Quantus anchor (`dev_qpow_unanchored`).
pub fn tie_rank(work_params: &WorkParams, height: u64, seal: &Seal) -> u32 {
    match seal {
        Seal::Qpow(q) if work_params.tie_rank_height > 0 && height >= work_params.tie_rank_height => q.header.number,
        _ => 0,
    }
}

/// Fork-choice order by work: the higher score, then the higher rank (`tie_rank`; unranked
/// blocks are 0), then the smaller block id. One total order, so every node picks the same tip
/// whatever order the blocks arrive in. The rank comes from the seal a node holds for a
/// block: a block sealed twice may rank differently on two nodes until the next block.
pub fn beats(score: &U320, rank: u32, id: &BlockId, other_score: &U320, other_rank: u32, other: &BlockId) -> bool {
    match score.cmp(other_score).then(rank.cmp(&other_rank)) {
        Ordering::Equal => id < other,
        o => o == Ordering::Greater,
    }
}

/// Leading byte of [`HeaderState::to_bytes`]. Version 3 (no tie rank) is still read, with rank
/// 0; older ones (2: no family anchor and offset) are refused: a client holding one checks its
/// headers again from the genesis.
pub const HEADER_STATE_VERSION: u8 = 4;

/// One checked header as a headers-only client keeps it: the block's place in the chain and
/// the ancestry values the next header is checked against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderState {
    pub id: BlockId,
    pub parent: BlockId,
    pub height: u64,
    pub time: u64,
    pub family: usize,
    pub recent: Vec<u8>,
    pub score: U320,
    pub families: Vec<FamilyState>,
    pub family_work: Vec<U320>,
    pub references: Vec<U320>,
    /// `tie_rank` of this block.
    pub rank: u32,
}

impl HeaderState {
    /// The genesis block `id` of a network with these work rules.
    pub fn genesis(work_params: &WorkParams, id: BlockId) -> Self {
        let n = work_params.families.len();
        Self {
            id,
            parent: [0; 64],
            height: 0,
            time: work_params.genesis_time,
            family: 0,
            recent: Vec::new(),
            score: U320::ZERO,
            families: vec![FamilyState::genesis(work_params.genesis_time); n],
            family_work: vec![U320::ZERO; n],
            references: work_params.families.iter().map(|f| work(f.initial_target)).collect(),
            rank: 0,
        }
    }

    pub fn ancestry(&self) -> Ancestry<'_> {
        Ancestry {
            height: self.height,
            time: self.time,
            families: &self.families,
            family_work: &self.family_work,
            references: &self.references,
            family: self.family,
            recent: &self.recent,
            score: self.score,
        }
    }

    /// The state of the block `id` with `header` and `seal`, after [`check_header`] gave `fam`
    /// and `target`.
    pub fn child(&self, work_params: &WorkParams, id: BlockId, header: &ChildHeader, seal: &Seal, fam: usize, target: U320) -> Result<Self, ChainError> {
        let a = advance(work_params, &self.ancestry(), header, fam, target)?;
        Ok(Self {
            id,
            parent: header.parent,
            height: header.height,
            time: header.time,
            family: fam,
            recent: a.recent,
            score: a.score,
            families: a.families,
            family_work: a.family_work,
            references: a.references,
            rank: tie_rank(work_params, header.height, seal),
        })
    }

    /// Fixed little-endian encoding, for a client's own storage (not a wire format).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 64 + 64 + 8 + 8 + 1 + 1 + SHARE_WINDOW + 40 + 1 + self.families.len() * 128);
        out.push(HEADER_STATE_VERSION);
        out.extend_from_slice(&self.id);
        out.extend_from_slice(&self.parent);
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.time.to_le_bytes());
        out.push(self.family as u8);
        out.push(self.recent.len() as u8);
        out.extend_from_slice(&self.recent);
        put_u320(&mut out, &self.score);
        out.push(self.families.len() as u8);
        for i in 0..self.families.len() {
            let f = &self.families[i];
            for v in [f.blocks, f.time, f.mark, f.lag as u64, f.anchor as u64, f.offset as u64] {
                out.extend_from_slice(&v.to_le_bytes());
            }
            put_u320(&mut out, &self.family_work[i]);
            put_u320(&mut out, &self.references[i]);
        }
        out.extend_from_slice(&self.rank.to_le_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader(bytes);
        let version = r.take(1)?[0];
        if version != 3 && version != HEADER_STATE_VERSION {
            return None;
        }
        let id = r.take(64)?.try_into().ok()?;
        let parent = r.take(64)?.try_into().ok()?;
        let (height, time) = (r.u64()?, r.u64()?);
        let family = r.take(1)?[0] as usize;
        let len = r.take(1)?[0] as usize;
        if len >= SHARE_WINDOW {
            return None;
        }
        let recent = r.take(len)?.to_vec();
        let score = r.u320()?;
        let n = r.take(1)?[0] as usize;
        if n == 0 || n > crate::work::MAX_FAMILIES || family >= n || recent.iter().any(|f| usize::from(*f) >= n) {
            return None;
        }
        let (mut families, mut family_work, mut references) = (Vec::new(), Vec::new(), Vec::new());
        for _ in 0..n {
            families.push(FamilyState { blocks: r.u64()?, time: r.u64()?, mark: r.u64()?, lag: r.u64()? as i64, anchor: r.u64()? as i64, offset: r.u64()? as i64 });
            family_work.push(r.u320()?);
            references.push(r.u320()?);
        }
        let rank = if version == 3 { 0 } else { u32::from_le_bytes(r.take(4)?.try_into().ok()?) };
        r.0.is_empty().then_some(Self { id, parent, height, time, family, recent, score, families, family_work, references, rank })
    }
}

fn put_u320(out: &mut Vec<u8>, v: &U320) {
    for limb in v.limbs() {
        out.extend_from_slice(&limb.to_le_bytes());
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn u320(&mut self) -> Option<U320> {
        let mut limbs = [0u64; 5];
        for l in &mut limbs {
            *l = self.u64()?;
        }
        Some(U320::from_limbs(limbs))
    }
}
