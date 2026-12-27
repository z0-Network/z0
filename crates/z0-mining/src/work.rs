//! Child work policy (docs/parent-chains.md, multi-family consensus): integer ASERT, upper-median-of-11 timestamp
//! rule, per-family minimum spacing, local future quarantine and the block weight.
//!
//! Multi-family: every proof family runs its own ASERT from the genesis time, counting only its
//! own blocks. Each block of a family adds `block_spacing` x (active families) to that family's
//! schedule, where a family is active until [`WorkParams::active_window`] seconds of chain time
//! pass without one of its blocks. The combined chain therefore keeps one block per
//! `block_spacing` (main and test 30 s, dev 60 s) with one, two or three families mining.
//!
//! A family's target is judged at the chain parent's time, so it eases while the family is
//! silent and the others mine. When the whole chain is silent it is judged at the block's own
//! time less [`WorkParams::stall_grace`] ([`reference_time`]), so every target eases with the
//! clock and the chain restarts without anyone's help. The first block after a silence is
//! judged with all of it; the family's schedule keeps at most [`WorkParams::kept_silence`] of
//! it, so a family that was away longer continues at most 2^[`KEPT_HALF_LIVES`] easier than it
//! left. The block that ends a stall keeps the stalled time in every family's schedule. A
//! family that stops is out of the count after [`ACTIVE_SPACINGS`] block spacings and the
//! others take over its share of the block time.
//!
//! The target moves at the half-life while the schedule is within [`WorkParams::knee`] of the
//! family's anchor and [`FAST_FACTOR`] times as fast beyond it. The anchor follows the schedule
//! over [`WorkParams::anchor_time`], so a new level of hashrate is quiet again within the hour.
//!
//! Every interval here is in seconds or in multiples of `block_spacing`; none is in blocks.

use crate::big::U320;
use crate::parents::ProofFamily;
use crate::treasury::TreasuryParams;

pub const SPACING: u64 = 60;
/// ASERT half-life of networks that do not set one (dev networks without a profile): 2 days.
pub const HALF_LIFE: u64 = 172_800;
/// ASERT half-life of main and test (genesis value): 10 minutes near the anchor, 1 minute
/// beyond the knee. Simulated in `tests/difficulty_sim.rs` against plain ASERT at 10 min, 5 min
/// and 200 s, an asymmetric rule, a launch ramp and LWMA.
pub const MAINNET_HALF_LIFE: u64 = 600;
pub const RADIX: i128 = 65_536;
pub const MEDIAN_WINDOW: usize = 11;
/// Seconds a header time may run ahead of local UTC on networks that do not set one (dev), and
/// the limit of relayed parent-chain headers over the z0 header time on every network (the
/// parent chains themselves allow 2 hours).
pub const FUTURE_LIMIT: u64 = 7_200;
/// Seconds a z0 header time may run ahead of local UTC on main and test (genesis value): 5
/// minutes. A block stamped that far ahead eases the next block's target by
/// 2^(300 / half-life), 41 % at 10 minutes, and gains nothing over the schedule.
pub const MAINNET_FUTURE_LIMIT: u64 = 300;
/// Minimum header-time distance between two blocks of one family on main and test, with every
/// family active (genesis value): 45 s, half of the 90 s a family aims at. See
/// [`family_min_time`].
pub const MAINNET_FAMILY_MIN_SPACING: u64 = 45;
pub const MAX_FAMILIES: usize = 3;
/// Block spacings of chain time without a block after which a family stops counting as
/// active and the others take over its share (10 minutes on main and test). A family mining
/// at its rate misses it once in about 800 of its blocks.
pub const ACTIVE_SPACINGS: u64 = 20;
/// Half-lives of one silence a family's schedule keeps at most: a family that lost hashrate
/// keeps that much easing from one block to the next, and a family that returns after a long
/// absence owes no more than that to its schedule.
pub const KEPT_HALF_LIVES: u64 = 2;
/// Half-lives of lag either way from a family's anchor within which its target moves at the
/// half-life ([`FamilyState::anchor`]).
pub const KNEE_HALF_LIVES: u64 = 1;
/// Beyond the knee the target moves this many times as fast (main and test: half-life 60 s).
pub const FAST_FACTOR: u64 = 10;
/// Half-lives of chain time over which a family's anchor follows its lag.
pub const ANCHOR_HALF_LIVES: u64 = 6;
/// Block spacings, beyond the future limit, a block may be stamped after its parent before
/// the chain counts as stalled ([`reference_time`]).
pub const STALL_SPACINGS: u64 = 10;
/// A family's reference work loses at most 1 / 2^8 with each of its blocks below it.
pub const REFERENCE_SHIFT: u32 = 8;
/// A family's reference work gains at most 1 / 2^10 with each of its blocks above it.
pub const REFERENCE_RISE_SHIFT: u32 = 10;
/// Most block spacings of relayed parent headers one block may carry ([`relay_budget`]).
pub const RELAY_CATCH_UP: u64 = 32;
/// Latest blocks of a branch over which a family's share is counted for the block weight.
pub const SHARE_WINDOW: usize = 12;
/// Blocks of one family among the latest [`SHARE_WINDOW`] that carry full weight.
pub const SHARE_LIMIT: usize = 6;
/// A block of a family beyond [`SHARE_LIMIT`] weighs 1 / CROWDED_DIVISOR.
pub const CROWDED_DIVISOR: u64 = 4;
/// Fixed-point bits of the geometric mean in [`block_weight`].
const MEAN_BITS: u32 = 16;
/// Fixed-point bits of the work / reference ratio in [`block_weight`].
const RATIO_BITS: u32 = 32;

/// One proof family's target schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FamilyParams {
    pub family: ProofFamily,
    /// Expected target of this family's first block (its ASERT anchor).
    pub initial_target: U320,
    /// Easiest admissible target L, with 1 <= initial_target <= L < 2^256.
    pub easiest_target: U320,
}

/// Authenticated network descriptor values. None of these are selected for production.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkParams {
    /// Genesis timestamp; it is also every family's ASERT anchor time.
    pub genesis_time: u64,
    /// Active proof families; the header's `family` byte indexes this list.
    pub families: Vec<FamilyParams>,
    /// Merged-mining chain identifier (AuxPoW). Provisional.
    pub aux_chain_id: u32,
    /// Combined target block time in seconds: [`SPACING`] (60 s) on the dev, 30 s on the
    /// main and test profiles (emission v2, `EmissionParams::block_target_seconds`).
    /// Each family aims at `block_spacing x active families` (90 s with three at 30 s).
    pub block_spacing: u64,
    /// ASERT half-life in seconds (genesis value): [`HALF_LIFE`] on dev networks without a
    /// profile, [`MAINNET_HALF_LIFE`] on main and test.
    pub half_life: u64,
    /// Seconds a header time may run ahead of local UTC before the block is deferred:
    /// [`FUTURE_LIMIT`] on dev networks without a profile, [`MAINNET_FUTURE_LIMIT`] on main and
    /// test.
    pub future_limit: u64,
    /// Minimum header-time distance in seconds between two blocks of one family when every
    /// family is active ([`family_min_time`]); 0 turns the rule off (dev).
    /// [`MAINNET_FAMILY_MIN_SPACING`] on main and test.
    pub family_min_spacing: u64,
    /// First height of the second difficulty rules: from it the family gap is half the
    /// family's spacing also for a family mining alone ([`family_min_time`]) and a silence
    /// eases a family no further than its easiest target ([`exponent_cap`]). Below it a family
    /// alone keeps the gap of two and a silence eases without bound. 0 on new networks.
    pub rules_v2_height: u64,
    /// First height without the treasury rule: from it parent coinbases need not pay the
    /// treasury and the parent miner keeps the reward. 0 keeps the rule forever. On main and
    /// test it is the end of the founders' reward (year 3).
    pub treasury_end_height: u64,
    /// First height of the parent reward split (`treasury::split_miner_ppm`): from it the parent
    /// miners keep a rising share and the treasury the rest. 0 = no split.
    pub parent_split_height: u64,
    /// First height of the fork-choice tie rank (`headers::tie_rank`): from it an equal score
    /// between two QPoW tips goes to the newer Quantus parent. 0 = never.
    pub tie_rank_height: u64,
    /// External-revenue treasury rule (SOAP: 100% of the parent miner revenue, see `treasury`).
    pub treasury: TreasuryParams,
}

impl WorkParams {
    /// Must a block at `height` pay the parent-chain treasury?
    pub fn treasury_due(&self, height: u64) -> bool {
        self.treasury_end_height == 0 || height < self.treasury_end_height
    }

    /// Miner share of parent rewards (ppm) for a block at `height`.
    pub fn parent_miner_ppm(&self, height: u64) -> u64 {
        crate::treasury::split_miner_ppm(self.parent_split_height, height)
    }
}

impl WorkParams {
    pub fn validate(&self) -> Result<(), &'static str> {
        self.treasury.validate()?;
        if self.families.is_empty() || self.families.len() > MAX_FAMILIES {
            return Err("require 1..=3 proof families");
        }
        if self.block_spacing == 0 || self.block_spacing > 3600 {
            return Err("block spacing must be 1..=3600 seconds");
        }
        if self.half_life < 300 || self.half_life > 604_800 {
            return Err("ASERT half-life must be 5 minutes to 7 days");
        }
        if self.half_life < self.future_limit {
            return Err("ASERT half-life must not be below the future time limit");
        }
        if self.future_limit < 60 || self.future_limit > FUTURE_LIMIT {
            return Err("future time limit must be 60 to 7200 seconds");
        }
        // A family aims at block_spacing x active families, so with this bound its blocks can
        // still come at twice the scheduled rate and ASERT can harden.
        if self.family_min_spacing * 2 > self.family_spacing() {
            return Err("family minimum spacing must not exceed half the family spacing");
        }
        for (i, f) in self.families.iter().enumerate() {
            if self.families[..i].iter().any(|g| g.family == f.family) {
                return Err("duplicate proof family");
            }
            if !f.family.implemented() {
                return Err("proof family not implemented");
            }
            if f.initial_target.is_zero()
                || f.initial_target > f.easiest_target
                || f.easiest_target.to_le_bytes().is_none()
            {
                return Err("require 1 <= initial target <= easiest target < 2^256");
            }
        }
        Ok(())
    }

    /// Largest per-family spacing: the block spacing times the configured families (dev:
    /// 60 s x 3 = 180 s; main and test: 30 s x 3 = 90 s). The spacing in force depends on the
    /// families active at the parent ([`family_spacing_at`]).
    pub fn family_spacing(&self) -> u64 {
        self.block_spacing * self.families.len() as u64
    }

    /// Seconds of chain time without a block after which a family is no longer active.
    pub fn active_window(&self) -> u64 {
        ACTIVE_SPACINGS * self.block_spacing
    }

    /// The most silence a family's schedule keeps from one block to the next:
    /// [`KEPT_HALF_LIVES`] half-lives.
    pub fn kept_silence(&self) -> u64 {
        KEPT_HALF_LIVES.saturating_mul(self.half_life)
    }

    /// Lag either way from the anchor within which a target moves at the half-life.
    pub fn knee(&self) -> u64 {
        KNEE_HALF_LIVES * self.half_life
    }

    /// Chain time over which a family's anchor follows its lag.
    pub fn anchor_time(&self) -> u64 {
        ANCHOR_HALF_LIVES * self.half_life
    }

    /// The lag ASERT sees for `d` seconds from the anchor: `d` within the knee, and beyond
    /// it the excess [`FAST_FACTOR`] times.
    pub fn stretched(&self, d: i128) -> i128 {
        let knee = self.knee() as i128;
        if d.abs() <= knee {
            return d;
        }
        d.signum() * (knee + (d.abs() - knee) * FAST_FACTOR as i128)
    }

    /// Seconds a block may be stamped after its parent before its target follows its own
    /// time: the future limit, so a forward stamp alone gains nothing, plus
    /// [`STALL_SPACINGS`] block spacings (main and test: 600 s).
    pub fn stall_grace(&self) -> u64 {
        self.future_limit + STALL_SPACINGS * self.block_spacing
    }
}

/// The exact ASERT rule of the reference cases in vectors/asert-cases.txt for anchor target `anchor_target`,
/// `d_t = t_parent - t_anchor_parent` (signed) and `d_h = h_parent - h_anchor`.
pub fn asert(anchor_target: U320, d_t: i128, d_h: u64, spacing: u64, half_life: u64, limit: U320) -> U320 {
    let n = (d_t - spacing as i128 * (d_h as i128 + 1)) * RADIX;
    let e = n / half_life as i128; // truncation toward zero
    let k = e.div_euclid(RADIX); // floor
    let f = e.rem_euclid(RADIX) as u128; // 0 <= f < R
    let poly = (195_766_423_245_049u128 * f + 971_821_376u128 * f * f + 5_127u128 * f * f * f + (1u128 << 47)) >> 48;
    let factor = RADIX as u64 + poly as u64;
    let p = anchor_target.checked_mul_u64(factor).expect("256-bit target times a 17-bit factor fits 320 bits");
    let s = k - 16;
    let result = if s >= 0 {
        if p.bits() as i128 + s > 256 {
            return limit;
        }
        p.checked_shl(s as u32).expect("bounded by the check above")
    } else {
        let right = -s;
        if right >= p.bits() as i128 {
            U320::ZERO
        } else {
            p.shr_floor(right as u32)
        }
    };
    let result = if result.is_zero() { U320::ONE } else { result };
    result.min(limit)
}

/// One family's schedule in a block's ancestry (that block inclusive). Derived from headers only,
/// so it is deterministic and follows reorganizations with the header tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FamilyState {
    /// Blocks of this family.
    pub blocks: u64,
    /// Header time of the family's latest block; the genesis time before its first.
    pub time: u64,
    /// Reference time the family's latest block was judged at ([`reference_time`]); the
    /// genesis time before its first.
    pub mark: u64,
    /// Seconds the family was behind (positive) or ahead of its schedule at `mark`.
    pub lag: i64,
    /// The lag the target last settled at. Within [`WorkParams::knee`] of it the target
    /// moves at the half-life, beyond it [`FAST_FACTOR`] times as fast. It follows the lag
    /// over [`WorkParams::anchor_time`], so a new level of hashrate is quiet again within
    /// about an hour.
    pub anchor: i64,
    /// Seconds added to the lag ASERT sees, so the target does not jump when the anchor
    /// moves: the fast moves beyond the knee, kept.
    pub offset: i64,
}

fn clamp64(x: i128) -> i64 {
    x.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

impl FamilyState {
    /// A family before its first block.
    pub fn genesis(genesis_time: u64) -> Self {
        Self { blocks: 0, time: genesis_time, mark: genesis_time, lag: 0, anchor: 0, offset: 0 }
    }

    /// Seconds behind schedule at reference time `at`.
    fn lag_at(&self, at: u64) -> i128 {
        self.lag as i128 + at as i128 - self.mark as i128
    }

    /// The lag ASERT sees for `lag`.
    fn exponent(&self, p: &WorkParams, lag: i128) -> i128 {
        self.offset as i128 + self.anchor as i128 + p.stretched(lag - self.anchor as i128)
    }

    /// The state after a block of this family stamped `time` and judged at `at`, with
    /// `spacing` from [`family_spacing_at`] at its parent. Of the silence before the block
    /// the schedule keeps at most [`WorkParams::kept_silence`]. The anchor moves toward the
    /// new lag by the share of [`WorkParams::anchor_time`] since the family's last block,
    /// and the offset takes up the difference.
    pub fn after_block(self, p: &WorkParams, at: u64, time: u64, spacing: u64) -> Self {
        let elapsed = at as i128 - self.mark as i128;
        let lag = clamp64(self.lag as i128 + elapsed.min(p.kept_silence() as i128) - spacing as i128) as i128;
        let anchor_time = p.anchor_time() as i128;
        let anchor = self.anchor as i128 + (lag - self.anchor as i128) * elapsed.clamp(0, anchor_time) / anchor_time;
        let offset = self.exponent(p, lag) - anchor - p.stretched(lag - anchor);
        Self { blocks: self.blocks + 1, time, mark: at, lag: lag as i64, anchor: anchor as i64, offset: clamp64(offset) }
    }

    /// The state after a block judged at `at` later than its parent's time `parent_time`
    /// (a stalled chain, [`reference_time`]): every family keeps the stalled time whole,
    /// beyond [`WorkParams::kept_silence`].
    pub fn after_stall(self, parent_time: u64, at: u64) -> Self {
        let s = at.saturating_sub(parent_time);
        Self { mark: self.mark.saturating_add(s), lag: clamp64(self.lag as i128 + s as i128), ..self }
    }

    /// The state with the lag ASERT sees at its mark held at `cap` at most: the offset gives
    /// up the excess. A target at the easiest already, the excess only delays the return of
    /// the difficulty, so the target itself does not change.
    pub fn capped(self, p: &WorkParams, cap: i128) -> Self {
        let excess = self.exponent(p, self.lag as i128) - cap;
        if excess <= 0 {
            return self;
        }
        Self { offset: clamp64(self.offset as i128 - excess), ..self }
    }
}

/// The lag ASERT may see for `family`: the least lag that brings its initial target to the
/// easiest. A silence of any length then eases a family to the easiest target and no
/// further, and its difficulty rises from the first block that comes early.
pub fn exponent_cap(p: &WorkParams, family: usize) -> i128 {
    let f = &p.families[family];
    let at_limit = |e: i128| asert(f.initial_target, e, 0, 0, p.half_life, f.easiest_target) == f.easiest_target;
    let (mut lo, mut hi) = (0i128, 257 * p.half_life as i128);
    if at_limit(lo) {
        return 0;
    }
    while hi - lo > 1 {
        let mid = (lo + hi) / 2;
        if at_limit(mid) {
            hi = mid;
        } else {
            lo = mid;
        }
    }
    hi
}

/// Every family's schedule after a block of `family` stamped `time` on a parent stamped
/// `parent_time` with schedules `states`.
/// `height` is the block's height.
pub fn states_after_block(p: &WorkParams, states: &[FamilyState], parent_time: u64, family: usize, time: u64, height: u64) -> Vec<FamilyState> {
    let at = reference_time(p, parent_time, time);
    let spacing = family_spacing_at(p, states, parent_time, family);
    let mut next: Vec<FamilyState> = states.iter().map(|s| s.after_stall(parent_time, at)).collect();
    next[family] = next[family].after_block(p, at, time, spacing);
    if height >= p.rules_v2_height {
        next[family] = next[family].capped(p, exponent_cap(p, family));
    }
    next
}

/// Whether a family counts for the spacing at a parent stamped `parent_time`: its latest
/// block (the genesis before its first) is less than the active window old.
pub fn is_active(p: &WorkParams, state: &FamilyState, parent_time: u64) -> bool {
    parent_time.saturating_sub(state.time) < p.active_window()
}

/// Active families at a parent stamped `parent_time`, plus `family` itself (the family mining
/// the next block counts as active). Always 1..=families.
pub fn active_families(p: &WorkParams, states: &[FamilyState], parent_time: u64, family: usize) -> u64 {
    states.iter().enumerate().filter(|(i, s)| *i == family || is_active(p, s, parent_time)).count() as u64
}

/// Spacing for the next block of `family`: the combined spacing times the active families
/// (main and test: 30 s with one family, 60 s with two, 90 s with three), so the chain keeps
/// one block per `block_spacing` overall however many families mine.
pub fn family_spacing_at(p: &WorkParams, states: &[FamilyState], parent_time: u64, family: usize) -> u64 {
    p.block_spacing * active_families(p, states, parent_time, family)
}

/// Multiple of each chain's per-block relay limit that a block stamped `time` on a parent
/// stamped `parent_time` may carry: one per block spacing since the parent, rounded up,
/// 1..=[`RELAY_CATCH_UP`]. After a silence the next block brings the parent views forward
/// by as much as the silent blocks would have.
pub fn relay_budget(p: &WorkParams, parent_time: u64, time: u64) -> u32 {
    time.saturating_sub(parent_time).div_ceil(p.block_spacing).clamp(1, RELAY_CATCH_UP) as u32
}

/// The time a block stamped `time` on a parent stamped `parent_time` is judged at: the
/// parent's time, or `time` less the stall grace when that is later. In normal operation it
/// is the parent's time and a miner's own stamp does not move its target.
pub fn reference_time(p: &WorkParams, parent_time: u64, time: u64) -> u64 {
    parent_time.max(time.saturating_sub(p.stall_grace()))
}

/// Expected target for the next block of family index `family` judged at reference time `at`
/// ([`reference_time`]), with `states` the parent's family schedule: ASERT from the family's
/// initial target over the seconds it is behind its schedule, stretched beyond the knee of
/// its anchor. A change in the number of active families only changes the next increments,
/// so a target never jumps.
pub fn expected_target(p: &WorkParams, family: usize, states: &[FamilyState], at: u64) -> U320 {
    let f = &p.families[family];
    let s = &states[family];
    // asert(d_t, d_h, spacing) uses d_t - spacing * (d_h + 1); spacing 0 gives d_t itself.
    asert(f.initial_target, s.exponent(p, s.lag_at(at)), 0, 0, p.half_life, f.easiest_target)
}

/// Upper median of the given (at most 11) predecessor times: sorted element floor(count/2).
pub fn median_time(times: &[u64]) -> u64 {
    assert!(!times.is_empty() && times.len() <= MEDIAN_WINDOW);
    let mut sorted = times.to_vec();
    sorted.sort_unstable();
    sorted[sorted.len() / 2]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeCheck {
    Ok,
    /// Consensus-invalid: not strictly after the median of past times.
    NotAfterMedian,
    /// Local quarantine (not invalid): more than `future_limit` seconds ahead of the local UTC
    /// reading (`WorkParams::future_limit`).
    Deferred,
}

pub fn check_time(candidate: u64, predecessor_times: &[u64], local_utc: u64, future_limit: u64) -> TimeCheck {
    if candidate <= median_time(predecessor_times) {
        return TimeCheck::NotAfterMedian;
    }
    if candidate > local_utc.saturating_add(future_limit) {
        return TimeCheck::Deferred;
    }
    TimeCheck::Ok
}

/// Earliest header time of the next block of `family` at `height` under the minimum spacing
/// rule, or `None` when the rule is off. `states` is the parent's family schedule and
/// `parent_time` the parent's header time.
///
/// The distance is `family_min_spacing x active families / families`: a fixed share of the
/// spacing the family aims at ([`family_spacing_at`]), counted from the family's latest block
/// and from the genesis before its first. One family can add at most one block per that
/// distance of chain time, however large its hashrate and whatever its target. On main and
/// test the distance is half the family's spacing for any number of active families, so a
/// family with more hashrate than its target asks for runs ahead of its schedule and ASERT
/// hardens it, also when it mines alone. Below [`WorkParams::rules_v2_height`] a family alone
/// counts as two.
pub fn family_min_time(p: &WorkParams, states: &[FamilyState], parent_time: u64, family: usize, height: u64) -> Option<u64> {
    if p.family_min_spacing == 0 {
        return None;
    }
    let families = p.families.len() as u64;
    let floor = if height >= p.rules_v2_height { 1 } else { 2.min(families) };
    let gap = p.family_min_spacing * active_families(p, states, parent_time, family).max(floor) / families;
    Some(states[family].time.saturating_add(gap))
}

/// work(T) = floor(2^256 / (T + 1)).
pub fn work(target: U320) -> U320 {
    U320::pow2(256).div_floor(target.checked_add(U320::ONE).expect("target < 2^256"))
}

/// A family's reference work after one of its blocks with `work`: it moves toward the
/// block's work by at most 1 / 2^[`REFERENCE_RISE_SHIFT`] up or 1 / 2^[`REFERENCE_SHIFT`]
/// down. It starts at work(initial target) and follows a falling difficulty by a factor e
/// per 256 blocks of the family, so a block at an eased target weighs little, and a rising
/// one by a factor e per 1,024, so the hashrate of one family cannot lift the weight of a
/// branch within hours.
pub fn next_reference(reference: U320, work: U320) -> U320 {
    if work >= reference {
        let step = reference.shr_floor(REFERENCE_RISE_SHIFT).max(U320::ONE);
        return reference.checked_add(step).map_or(work, |r| r.min(work));
    }
    let decayed = reference.checked_sub(reference.shr_floor(REFERENCE_SHIFT)).expect("x >> 8 <= x");
    work.max(decayed)
}

/// Fork-choice weight of a block of `family` with `work`. `references` are the family
/// references after the block ([`next_reference`]) and `crowded` says that the family holds
/// more than [`SHARE_LIMIT`] of the latest [`SHARE_WINDOW`] blocks, this one included:
///
///   weight = geometric mean of the references x min(work, references[family]) / references[family]
///
/// and a quarter of that when `crowded` on a network with more than one family. A block at
/// or above its family's reference weighs the same whichever family mined it, and the
/// geometric mean keeps the weight proportional to real work as the difficulty of every
/// family moves over days. The chain score is the sum of the weights. With one family the
/// weight is the reference (times 2^16) for a block at or above it.
///
/// Consequence: over any stretch of a branch one family carries full weight for at most
/// half of the blocks, whatever its hashrate and however cheap its blocks. A branch needs
/// the real work of a second family to outweigh a chain that two or three families extend.
///
/// `None` only on overflow, which needs work near 2^256.
pub fn block_weight(references: &[U320], family: usize, work: U320, crowded: bool) -> Option<U320> {
    let n = references.len();
    let mut product = vec![1u64];
    for r in references {
        product = mul_wide(&mul_wide(&product, &r.limbs()), &[1u64 << MEAN_BITS]);
    }
    // The ratio is at most 2^RATIO_BITS.
    let ratio = work.min(references[family]).checked_shl(RATIO_BITS)?.div_floor(references[family]).limbs()[0];
    let weight = nth_root(&product, n).checked_mul_u64(ratio)?.shr_floor(RATIO_BITS);
    Some(if n > 1 && crowded { weight.div_floor(U320::from_u64(CROWDED_DIVISOR)) } else { weight })
}

/// floor(value^(1/n)) of a little-endian limb value; the root must fit 320 bits.
fn nth_root(value: &[u64], n: usize) -> U320 {
    let value = trimmed(value);
    let Some(top) = value.last() else { return U320::ZERO };
    let bits = value.len() as u32 * 64 - top.leading_zeros();
    let mut root = U320::ZERO;
    for bit in (0..bits.div_ceil(n as u32)).rev() {
        let candidate = root.checked_add(U320::pow2(bit)).expect("the bit is clear");
        let mut power = candidate.limbs().to_vec();
        for _ in 1..n {
            power = mul_wide(&power, &candidate.limbs());
        }
        if cmp_wide(trimmed(&power), value) != std::cmp::Ordering::Greater {
            root = candidate;
        }
    }
    root
}

fn trimmed(limbs: &[u64]) -> &[u64] {
    let len = limbs.iter().rposition(|&l| l != 0).map_or(0, |i| i + 1);
    &limbs[..len]
}

/// Compare two trimmed little-endian limb values.
fn cmp_wide(a: &[u64], b: &[u64]) -> std::cmp::Ordering {
    a.len().cmp(&b.len()).then_with(|| a.iter().rev().cmp(b.iter().rev()))
}

fn mul_wide(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut out = vec![0u64; a.len() + b.len()];
    for (i, &x) in a.iter().enumerate() {
        let mut carry = 0u128;
        for (j, &y) in b.iter().enumerate() {
            let t = out[i + j] as u128 + x as u128 * y as u128 + carry;
            out[i + j] = t as u64;
            carry = t >> 64;
        }
        out[i + b.len()] = carry as u64;
    }
    out
}
z0_ledger::snap_struct!(FamilyState { blocks, time, mark, lag, anchor, offset });

