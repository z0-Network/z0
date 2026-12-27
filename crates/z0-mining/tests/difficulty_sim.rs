//! Difficulty and fork-choice simulator: hashrate traces per family against the consensus
//! work rules (`work::expected_target`, `reference_time`, `family_min_time`,
//! `family_spacing_at`, `FamilyState::after_block`, `block_weight`), as `Chain` applies them.
//!
//! Each family finds blocks as a Poisson process at `hashrate x target / 2^256` against the
//! target the rules give for its template. Templates are rebuilt every [`REFRESH`] seconds
//! and on every block, stamped by the miner's policy, never below the median and family
//! bounds and never more than the future limit ahead of the clock. Hashrate 1.0 is the rate
//! that meets the family spacing at the initial target. One fixed seed per scenario.
//!
//! [`Before`] is a copy of an older rule set (parent-time ASERT anchored at the family's first
//! block, activity counted in blocks, run-length weight). [`Lwma`] is a per-family linearly
//! weighted moving average (Zawy LWMA-1) under the same family bounds, as a candidate.
//! `report` prints every scenario under the main half-life and the candidates
//! (`--ignored --nocapture`).

use z0_mining::parents::ProofFamily;
use z0_mining::treasury::TreasuryParams;
use z0_mining::work::{self, block_weight, family_min_time, median_time, next_reference, reference_time, MAINNET_FAMILY_MIN_SPACING, MAINNET_FUTURE_LIMIT, MAINNET_HALF_LIFE, MEDIAN_WINDOW, SHARE_LIMIT, SHARE_WINDOW};
use z0_mining::{asert, expected_target, family_spacing_at, FamilyParams, FamilyState, WorkParams, U320};

const G: u64 = 1_800_000_000;
const HOUR: f64 = 3_600.0;
const DAY: f64 = 86_400.0;
const REFRESH: f64 = 15.0;
const LANES: usize = 3;

fn tf(t: U320) -> f64 {
    t.limbs().iter().rev().fold(0.0, |a, l| a * 18_446_744_073_709_551_616.0 + *l as f64)
}

fn from_f(x: f64) -> U320 {
    if x < 9e15 {
        return U320::from_u64(x.max(1.0) as u64);
    }
    let shift = x.log2().floor() as i32 - 52;
    U320::from_u64((x / 2f64.powi(shift)) as u64).checked_shl(shift as u32).unwrap_or(U320::pow2(256))
}

#[derive(Clone)]
struct Rng(u64);
impl Rng {
    fn unit(&mut self) -> f64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 11) as f64 + 0.5) / (1u64 << 53) as f64
    }
}

/// The rules under test, as a chain tip.
trait Rules: Clone {
    fn params(&self) -> &WorkParams;
    /// Earliest header time the family bound allows on the tip.
    fn min_time(&self, lane: usize) -> Option<u64>;
    /// Target of a block of `lane` on the tip stamped `time`.
    fn target(&self, lane: usize, time: u64) -> U320;
    fn accept(&mut self, lane: usize, time: u64);
    /// Least header-time distance of the lane's next block from its latest.
    fn lane_gap(&self, lane: usize) -> u64;
    /// Fork-choice score of the tip.
    fn score(&self) -> f64;
}

fn work_params(half_life: u64, future_limit: u64, family_min_spacing: u64) -> WorkParams {
    let fam = |family| FamilyParams { family, initial_target: U320::pow2(200), easiest_target: U320::pow2(255) };
    WorkParams {
        genesis_time: G,
        families: vec![fam(ProofFamily::Sha256dAuxPow), fam(ProofFamily::QuantusQpow), fam(ProofFamily::ScryptAuxPow)],
        aux_chain_id: 0x5a30,
        block_spacing: 30,
        half_life,
        future_limit,
        family_min_spacing,
        rules_v2_height: 0,
        treasury_end_height: 0,
        parent_split_height: 0,
        tie_rank_height: 0,
        treasury: TreasuryParams::dev(),
    }
}

#[derive(Clone)]
struct Weights {
    references: Vec<U320>,
    lanes: Vec<usize>,
    score: f64,
}

impl Weights {
    fn new(p: &WorkParams) -> Self {
        Weights { references: p.families.iter().map(|f| work::work(f.initial_target)).collect(), lanes: vec![], score: 0.0 }
    }

    /// Add a block; `by_run` selects the replaced rule (quarter weight from the seventh
    /// consecutive block of a family) instead of the share of the latest blocks.
    fn add(&mut self, lane: usize, target: U320, by_run: bool) {
        let w = work::work(target);
        let r = self.references[lane];
        self.references[lane] = if by_run { w.max(r.checked_sub(r.shr_floor(8)).unwrap()) } else { next_reference(r, w) };
        self.lanes.push(lane);
        let crowded = if by_run {
            self.lanes.iter().rev().take_while(|l| **l == lane).count() > 6
        } else {
            self.lanes.iter().rev().take(SHARE_WINDOW).filter(|l| **l == lane).count() > SHARE_LIMIT
        };
        self.score += tf(block_weight(&self.references, lane, w, crowded).unwrap());
    }
}

/// A rule set to compare, all times in seconds.
#[derive(Clone, Copy)]
struct Knobs {
    /// Half-life while a family is behind its schedule (easing) and ahead of it (hardening).
    down: u64,
    up: u64,
    /// Knee: beyond `knee.0` seconds of lag either way from the anchor the half-life is
    /// `knee.1`.
    knee: (u64, u64),
    /// The anchor follows the lag over this many seconds, 0 for an anchor fixed at 0.
    tau: u64,
    window: u64,
    /// Kept silence.
    keep: u64,
    /// Least active families the family gap counts.
    floor: u64,
    /// Launch: both half-lives start at `launch.1` and grow linearly to `down` and `up` over
    /// the first `launch.0` seconds.
    launch: (u64, u64),
    /// A block that ends a stall keeps the stalled time in every family's schedule.
    stall: bool,
    /// A silence eases a family to the easiest target and no further ().
    cap: bool,
    /// Stall grace, 0 for the rules' own.
    grace: u64,
}

impl Knobs {
    fn half_life(&self, lag: i128, at: u64) -> u64 {
        let h = if lag < 0 { self.up } else { self.down };
        let (span, start) = self.launch;
        let t = at.saturating_sub(G);
        if span == 0 || t >= span || start >= h {
            return h;
        }
        start + (h - start) * t / span
    }

    /// The lag ASERT sees at half-life `down`: the lag itself within the knee, the excess
    /// stretched by `down / fast` beyond it.
    fn stretched(&self, lag: i128) -> i128 {
        let (knee, fast) = (self.knee.0 as i128, self.knee.1 as i128);
        if fast == 0 || lag.abs() <= knee {
            return lag;
        }
        lag.signum() * (knee + (lag.abs() - knee) * self.down as i128 / fast)
    }

    /// The lag ASERT sees for `lag` with anchor `a` and offset `c`.
    fn exponent(&self, lag: i128, (a, c): (i64, i64)) -> i128 {
        c as i128 + a as i128 + self.stretched(lag - a as i128)
    }

    fn reference(&self, p: &WorkParams, parent_time: u64, time: u64) -> u64 {
        if self.grace == 0 {
            return reference_time(p, parent_time, time);
        }
        parent_time.max(time.saturating_sub(self.grace))
    }
}

/// The rules of this branch. `knobs` replaces the rules of `work` (`None`: as `work` has
/// them), to compare other values.
#[derive(Clone)]
struct Main {
    p: WorkParams,
    parent_time: u64,
    states: Vec<FamilyState>,
    weights: Weights,
    knobs: Option<Knobs>,
    /// Per lane anchor and offset of the knee.
    anchors: Vec<(i64, i64)>,
}

impl Main {
    fn new(p: WorkParams) -> Self {
        Main { parent_time: p.genesis_time, states: vec![FamilyState::genesis(p.genesis_time); LANES], weights: Weights::new(&p), knobs: None, anchors: vec![(0, 0); LANES], p }
    }

    fn with(p: WorkParams, knobs: Knobs) -> Self {
        Main { knobs: Some(knobs), ..Main::new(p) }
    }

    fn active(&self, lane: usize) -> u64 {
        match self.knobs {
            Some(k) => self.states.iter().enumerate().filter(|(i, s)| *i == lane || self.parent_time.saturating_sub(s.time) < k.window).count() as u64,
            None => work::active_families(&self.p, &self.states, self.parent_time, lane),
        }
    }
}

impl Rules for Main {
    fn params(&self) -> &WorkParams {
        &self.p
    }
    fn min_time(&self, lane: usize) -> Option<u64> {
        if self.knobs.is_none() {
            return family_min_time(&self.p, &self.states, self.parent_time, lane, 1);
        }
        Some(self.states[lane].time + self.lane_gap(lane))
    }
    fn target(&self, lane: usize, time: u64) -> U320 {
        let Some(k) = self.knobs else { return expected_target(&self.p, lane, &self.states, reference_time(&self.p, self.parent_time, time)) };
        let at = k.reference(&self.p, self.parent_time, time);
        let s = self.states[lane];
        let lag = s.lag as i128 + at as i128 - s.mark as i128;
        let f = &self.p.families[lane];
        asert(f.initial_target, k.exponent(lag, self.anchors[lane]), 0, 0, k.half_life(lag, at), f.easiest_target)
    }
    fn lane_gap(&self, lane: usize) -> u64 {
        match self.knobs {
            Some(k) => self.p.family_min_spacing * self.active(lane).max(k.floor) / LANES as u64,
            None => family_min_time(&self.p, &self.states, self.parent_time, lane, 1).map_or(0, |t| t - self.states[lane].time),
        }
    }
    fn accept(&mut self, lane: usize, time: u64) {
        self.weights.add(lane, self.target(lane, time), false);
        let Some(k) = self.knobs else {
            self.states = work::states_after_block(&self.p, &self.states, self.parent_time, lane, time, 1);
            self.parent_time = time;
            return;
        };
        let at = k.reference(&self.p, self.parent_time, time);
        let spacing = self.p.block_spacing * self.active(lane);
        if k.stall && at > self.parent_time {
            let s = (at - self.parent_time) as i64;
            for st in self.states.iter_mut() {
                st.mark += s as u64;
                st.lag += s;
            }
        }
        let elapsed = at.saturating_sub(self.states[lane].mark) as i64;
        let old = self.states[lane];
        let keep = k.keep;
        let lag = old.lag + (at as i64 - old.mark as i64).min(keep as i64) - spacing as i64;
        self.states[lane] = FamilyState { blocks: old.blocks + 1, time, mark: at, lag, ..old };
        if k.tau > 0 {
            let (a, c) = self.anchors[lane];
            let moved = a + ((lag - a) as i128 * elapsed.min(k.tau as i64) as i128 / k.tau as i128) as i64;
            let c = (k.exponent(lag as i128, (a, c)) - moved as i128 - k.stretched(lag as i128 - moved as i128)) as i64;
            self.anchors[lane] = (moved, c);
        }
        if k.cap {
            let (a, c) = self.anchors[lane];
            let excess = k.exponent(lag as i128, (a, c)) - work::exponent_cap(&self.p, lane);
            if excess > 0 {
                self.anchors[lane] = (a, (c as i128 - excess) as i64);
            }
        }
        self.parent_time = time;
    }
    fn score(&self) -> f64 {
        self.weights.score
    }
}

/// Per-family LWMA over the family's own latest `n` blocks: next target = mean target x
/// linearly weighted mean solve time / family spacing, solve times kept monotonic and capped
/// at 6 spacings. A silent family does not ease until its next block. Family bounds, activity
/// and weight as in [`Main`].
#[derive(Clone)]
struct Lwma {
    p: WorkParams,
    n: usize,
    parent_time: u64,
    states: Vec<FamilyState>,
    history: Vec<Vec<(u64, f64)>>,
    weights: Weights,
}

impl Lwma {
    fn new(p: WorkParams, n: usize) -> Self {
        Lwma { n, parent_time: p.genesis_time, states: vec![FamilyState::genesis(p.genesis_time); LANES], history: vec![vec![]; LANES], weights: Weights::new(&p), p }
    }
}

impl Rules for Lwma {
    fn params(&self) -> &WorkParams {
        &self.p
    }
    fn min_time(&self, lane: usize) -> Option<u64> {
        family_min_time(&self.p, &self.states, self.parent_time, lane, 1)
    }
    fn target(&self, lane: usize, _: u64) -> U320 {
        let f = &self.p.families[lane];
        let h = &self.history[lane];
        if h.len() < 3 {
            return f.initial_target;
        }
        let recent = &h[h.len() - h.len().min(self.n + 1)..];
        let spacing = family_spacing_at(&self.p, &self.states, self.parent_time, lane) as f64;
        let (mut prev, mut weighted, mut sum) = (recent[0].0, 0.0, 0.0);
        for (i, (time, target)) in recent[1..].iter().enumerate() {
            let this = (*time).max(prev + 1);
            weighted += ((this - prev) as f64).min(6.0 * spacing) * (i + 1) as f64;
            prev = this;
            sum += target;
        }
        let n = (recent.len() - 1) as f64;
        from_f(sum / n * weighted / (n * (n + 1.0) / 2.0) / spacing).min(f.easiest_target)
    }
    fn lane_gap(&self, lane: usize) -> u64 {
        family_min_time(&self.p, &self.states, self.parent_time, lane, 1).map_or(0, |t| t - self.states[lane].time)
    }
    fn accept(&mut self, lane: usize, time: u64) {
        let target = self.target(lane, time);
        self.weights.add(lane, target, false);
        self.history[lane].push((time, tf(target)));
        let at = reference_time(&self.p, self.parent_time, time);
        let spacing = family_spacing_at(&self.p, &self.states, self.parent_time, lane);
        self.states[lane] = self.states[lane].after_block(&self.p, at, time, spacing);
        self.parent_time = time;
    }
    fn score(&self) -> f64 {
        self.weights.score
    }
}

#[derive(Clone, Copy, Default)]
struct BeforeLane {
    blocks: u64,
    last_height: u64,
    last_parent_time: u64,
    anchor_time: u64,
    scheduled: u64,
    time: u64,
}

/// The replaced rules (master ca67f97).
#[derive(Clone)]
struct Before {
    p: WorkParams,
    height: u64,
    parent_time: u64,
    lanes: Vec<BeforeLane>,
    weights: Weights,
}

impl Before {
    const ACTIVE_BLOCKS: u64 = 2_880;

    fn new(p: WorkParams) -> Self {
        Before { height: 0, parent_time: p.genesis_time, lanes: vec![BeforeLane::default(); LANES], weights: Weights::new(&p), p }
    }

    fn active(&self, lane: usize) -> u64 {
        self.lanes.iter().enumerate().filter(|(i, s)| *i == lane || (s.blocks > 0 && self.height - s.last_height < Self::ACTIVE_BLOCKS)).count() as u64
    }
}

impl Rules for Before {
    fn params(&self) -> &WorkParams {
        &self.p
    }
    fn min_time(&self, lane: usize) -> Option<u64> {
        let s = &self.lanes[lane];
        (self.p.family_min_spacing > 0 && s.blocks > 0).then(|| s.time + self.p.family_min_spacing * self.active(lane) / LANES as u64)
    }
    fn target(&self, lane: usize, _: u64) -> U320 {
        let (f, s) = (&self.p.families[lane], &self.lanes[lane]);
        if s.blocks == 0 {
            return f.initial_target;
        }
        let d_t = self.parent_time as i128 - s.anchor_time as i128 - s.scheduled as i128;
        asert(f.initial_target, d_t, 0, 0, self.p.half_life, f.easiest_target)
    }
    fn lane_gap(&self, lane: usize) -> u64 {
        self.p.family_min_spacing * self.active(lane) / LANES as u64
    }
    fn accept(&mut self, lane: usize, time: u64) {
        self.weights.add(lane, self.target(lane, time), true);
        let spacing = self.p.block_spacing * self.active(lane);
        let s = self.lanes[lane];
        let away = if s.blocks > 0 && self.height + 1 - s.last_height > Self::ACTIVE_BLOCKS { self.parent_time.saturating_sub(s.last_parent_time) } else { 0 };
        self.lanes[lane] = BeforeLane {
            blocks: s.blocks + 1,
            last_height: self.height + 1,
            last_parent_time: self.parent_time,
            anchor_time: if s.blocks == 0 { self.parent_time } else { s.anchor_time },
            scheduled: s.scheduled + spacing + away,
            time,
        };
        self.height += 1;
        self.parent_time = time;
    }
    fn score(&self) -> f64 {
        self.weights.score
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Stamp {
    /// The clock, or the earliest valid time when that is later.
    Clock,
    /// As far ahead of the clock as the future limit allows.
    Ahead,
    /// The earliest valid time.
    Floor,
}

/// Hashrate steps `(from second, rate)`; the rate before the first step is 0.
type Trace = Vec<(f64, f64)>;

fn rate_at(trace: &Trace, t: f64) -> f64 {
    trace.iter().rev().find(|(from, _)| *from <= t).map_or(0.0, |(_, r)| *r)
}

fn next_step(trace: &Trace, t: f64) -> f64 {
    trace.iter().map(|(from, _)| *from).find(|from| *from > t).unwrap_or(f64::INFINITY)
}

#[derive(Clone)]
struct Miner {
    lane: usize,
    trace: Trace,
    stamp: Stamp,
    /// Mine only while the lane's target is at least this multiple of the initial target
    /// (a hopper that waits for an easy lane).
    easier_than: Option<f64>,
}

struct Block {
    at: f64,
    lane: usize,
    miner: usize,
    score: f64,
}

#[derive(Clone)]
struct Tip<R: Rules> {
    rules: R,
    stamps: Vec<u64>,
    t: f64,
    rng: Rng,
    /// Seconds a block takes to reach the other miners. A block another miner finds in that
    /// time is on the old tip and is orphaned.
    delay: f64,
    /// Time and miner of the latest block.
    last: (f64, usize),
    /// Miners that found an orphan since; they wait for the block.
    stale: Vec<usize>,
}

struct Run {
    blocks: Vec<Block>,
    /// Per lane: `(second, expected blocks per family spacing at the live hashrate)`, one
    /// sample a minute.
    pace: Vec<Vec<(f64, f64)>>,
    /// `(second, expected block gap of the chain)`, one sample a minute: each lane at its live
    /// hashrate and target, no faster than one block per its least gap.
    chain: Vec<(f64, f64)>,
    /// Per miner: `(second, hash seconds)` while mining, in hashrate units.
    hash: Vec<Vec<(f64, f64)>>,
    /// Seconds at which an orphan was found.
    orphans: Vec<f64>,
    end: f64,
}

impl<R: Rules> Tip<R> {
    fn new(rules: R, seed: u64) -> Self {
        Tip { rules, stamps: vec![G], t: 0.0, rng: Rng(seed | 1), delay: 0.0, last: (f64::NEG_INFINITY, usize::MAX), stale: vec![] }
    }

    fn delayed(rules: R, seed: u64, delay: f64) -> Self {
        Tip { delay, ..Tip::new(rules, seed) }
    }

    fn advance(&mut self, miners: &[Miner], end: f64) -> Run {
        let p = self.rules.params().clone();
        let limit = p.future_limit;
        let spacing = p.family_spacing() as f64;
        let initial: Vec<f64> = p.families.iter().map(|f| tf(f.initial_target)).collect();
        let mut run = Run { blocks: vec![], pace: vec![vec![]; LANES], chain: vec![], hash: vec![vec![]; miners.len()], orphans: vec![], end };
        let mut sampled = self.t - 60.0;
        while self.t < end {
            let t = self.t;
            let now = G + t as u64;
            let past = &self.stamps[self.stamps.len().saturating_sub(MEDIAN_WINDOW)..];
            let after_median = median_time(past) + 1;
            let mut segment = (t + REFRESH).min(end);
            let arrives = self.last.0 + self.delay;
            if t < arrives {
                segment = segment.min(arrives);
            } else {
                self.stale.clear();
            }
            let mut speed = vec![0.0; miners.len()];
            let mut times = vec![0u64; miners.len()];
            let mut on = vec![0.0; miners.len()];
            for (i, m) in miners.iter().enumerate() {
                segment = segment.min(next_step(&m.trace, t));
                let rate = rate_at(&m.trace, t);
                if rate == 0.0 {
                    continue;
                }
                if m.easier_than.is_some_and(|x| tf(self.rules.target(m.lane, now.max(after_median))) < x * initial[m.lane]) {
                    continue;
                }
                on[i] = rate;
                if self.stale.contains(&i) {
                    continue;
                }
                let floor = after_median.max(self.rules.min_time(m.lane).unwrap_or(0));
                let time = match m.stamp {
                    Stamp::Clock => now.max(floor),
                    Stamp::Ahead => (now + limit).max(floor),
                    Stamp::Floor => floor,
                };
                if time > now + limit {
                    // Peers defer the block until their clocks allow the stamp.
                    segment = segment.min((time - limit - G) as f64);
                    continue;
                }
                times[i] = time;
                speed[i] = rate * tf(self.rules.target(m.lane, time)) / initial[m.lane] / spacing;
            }
            if t - sampled >= 60.0 {
                sampled = t;
                let mut blocks_per_second = 0.0;
                for lane in 0..LANES {
                    let rate: f64 = miners.iter().zip(&on).filter(|(m, _)| m.lane == lane).map(|(_, r)| r).sum();
                    let target = tf(self.rules.target(lane, now.max(after_median))) / initial[lane];
                    run.pace[lane].push((t, rate * target));
                    if rate > 0.0 {
                        blocks_per_second += 1.0 / (spacing / (rate * target)).max(self.rules.lane_gap(lane) as f64);
                    }
                }
                run.chain.push((t, if blocks_per_second > 0.0 { 1.0 / blocks_per_second } else { 1e9 }));
            }
            let total: f64 = speed.iter().sum();
            let dt = if total > 0.0 { -self.rng.unit().ln() / total } else { f64::INFINITY };
            let until = (t + dt).min(segment.max(t + 1e-6));
            for (i, r) in on.iter().enumerate() {
                if *r > 0.0 {
                    run.hash[i].push((t, r * (until - t)));
                }
            }
            if t + dt >= segment {
                self.t = segment.max(t + 1e-6);
                continue;
            }
            self.t = t + dt;
            let mut pick = self.rng.unit() * total;
            let mut found = 0;
            for (i, s) in speed.iter().enumerate() {
                if *s > 0.0 {
                    found = i;
                    if pick < *s {
                        break;
                    }
                    pick -= s;
                }
            }
            if self.t < self.last.0 + self.delay && found != self.last.1 {
                run.orphans.push(self.t);
                self.stale.push(found);
                continue;
            }
            self.last = (self.t, found);
            self.stale.clear();
            self.rules.accept(miners[found].lane, times[found]);
            self.stamps.push(times[found]);
            run.blocks.push(Block { at: self.t, lane: miners[found].lane, miner: found, score: self.rules.score() });
        }
        run
    }
}

struct Stats {
    mean_gap: f64,
    worst_gap: f64,
    share: [f64; LANES],
    /// Blocks against the schedule of one per block spacing, in percent.
    issued: f64,
    worst_hour_issued: f64,
    worst_day_issued: (f64, f64),
    /// Standard deviation of the block gaps over their mean.
    gap_cv: f64,
    /// Standard deviation of the blocks per hour against the schedule, in percent.
    #[allow(dead_code)]
    hour_spread: f64,
}

impl Run {
    fn count(&self, lane: Option<usize>, from: f64, to: f64) -> f64 {
        self.blocks.iter().filter(|b| lane.is_none_or(|l| b.lane == l) && b.at >= from && b.at < to).count() as f64
    }

    fn stats(&self, from: f64, to: f64) -> Stats {
        let mut edges = vec![from];
        edges.extend(self.blocks.iter().filter(|b| b.at >= from && b.at < to).map(|b| b.at));
        edges.push(to);
        let gaps: Vec<f64> = edges.windows(2).map(|w| w[1] - w[0]).collect();
        let inner = &gaps[1..gaps.len() - 1];
        let (mut hour_max, mut day) = (0.0f64, (f64::INFINITY, 0.0f64));
        let mut hours = vec![];
        let mut a = from;
        while a + HOUR <= to {
            let all = self.count(None, a, a + HOUR);
            hours.push(all / 120.0 * 100.0);
            hour_max = hour_max.max(all / 120.0 * 100.0);
            a += HOUR;
        }
        let mut a = from;
        while a + DAY <= to {
            let all = self.count(None, a, a + DAY) / 2_880.0 * 100.0;
            day = (day.0.min(all), day.1.max(all));
            a += DAY;
        }
        let n = (edges.len() - 2).max(1) as f64;
        let spread = |v: &[f64]| {
            let mean = v.iter().sum::<f64>() / v.len().max(1) as f64;
            ((v.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / v.len().max(1) as f64).sqrt(), mean)
        };
        let (gap_sd, gap_mean) = spread(inner);
        Stats {
            gap_cv: gap_sd / gap_mean,
            hour_spread: spread(&hours).0,
            mean_gap: (to - from) / n,
            worst_gap: gaps.iter().cloned().fold(0.0, f64::max),
            share: [0, 1, 2].map(|l| self.count(Some(l), from, to) / n * 100.0),
            issued: n / ((to - from) / 30.0) * 100.0,
            worst_hour_issued: hour_max,
            worst_day_issued: day,
        }
    }

    /// Hours after `from` until every mined lane is back within a factor 2 of its spacing for
    /// good; infinite when one still is not two hours before the end.
    fn recovery(&self, from: f64) -> f64 {
        let mut last_off = from;
        for lane in &self.pace {
            for (t, pace) in lane {
                if *t >= from && *pace > 0.0 && !(0.5..=2.0).contains(pace) {
                    last_off = last_off.max(*t);
                }
            }
        }
        if last_off > self.end - 2.0 * HOUR {
            f64::INFINITY
        } else {
            (last_off - from) / HOUR
        }
    }

    fn mined_by(&self, miner: usize, from: f64, to: f64) -> f64 {
        self.blocks.iter().filter(|b| b.miner == miner && b.at >= from && b.at < to).count() as f64
    }

    /// Minutes after `from` until the 10 minute mean of the chain's expected block gap is
    /// within 20 % of the block spacing (24 to 36 s); infinite when it never gets there.
    fn settle20(&self, from: f64) -> f64 {
        let after: Vec<f64> = self.chain.iter().filter(|(t, _)| *t >= from).map(|(_, g)| *g).collect();
        after.windows(10).position(|w| (24.0..=36.0).contains(&(w.iter().sum::<f64>() / 10.0))).map_or(f64::INFINITY, |i| (i + 10) as f64)
    }

    /// Minutes after `from` until the 10 minute mean of the expected block gap stays within
    /// 24 to 36 s for the next hour; infinite when it never does.
    fn settle_hold(&self, from: f64) -> f64 {
        let after: Vec<f64> = self.chain.iter().filter(|(t, _)| *t >= from).map(|(_, g)| *g).collect();
        let ok: Vec<bool> = after.windows(10).map(|w| (24.0..=36.0).contains(&(w.iter().sum::<f64>() / 10.0))).collect();
        ok.windows(60).position(|w| w.iter().all(|x| *x)).map_or(f64::INFINITY, |i| (i + 10) as f64)
    }

    /// Minutes in `from..to` with the chain's expected block gap above 36 s and below 24 s,
    /// and the largest expected gap in seconds.
    fn chain_pace(&self, from: f64, to: f64) -> (f64, f64, f64) {
        let gaps: Vec<f64> = self.chain.iter().filter(|(t, _)| *t >= from && *t < to).map(|(_, g)| *g).collect();
        (gaps.iter().filter(|g| **g > 36.0).count() as f64, gaps.iter().filter(|g| **g < 24.0).count() as f64, gaps.iter().cloned().fold(0.0, f64::max))
    }

    /// Orphans over all blocks found in `from..to`, in percent.
    fn orphaned(&self, from: f64, to: f64) -> f64 {
        let o = self.orphans.iter().filter(|t| **t >= from && **t < to).count() as f64;
        o / (o + self.count(None, from, to)).max(1.0) * 100.0
    }

    fn hashed(&self, miner: usize, from: f64, to: f64) -> f64 {
        self.hash[miner].iter().filter(|(t, _)| *t >= from && *t < to).map(|(_, h)| h).sum()
    }

    /// Blocks per unit of hash of `miner` over those of the other miners of its lane.
    fn gain(&self, miners: &[Miner], miner: usize, from: f64, to: f64) -> f64 {
        let lane = miners[miner].lane;
        let others: Vec<usize> = (0..miners.len()).filter(|i| *i != miner && miners[*i].lane == lane).collect();
        let theirs = others.iter().map(|i| self.mined_by(*i, from, to)).sum::<f64>() / others.iter().map(|i| self.hashed(*i, from, to)).sum::<f64>();
        self.mined_by(miner, from, to) / self.hashed(miner, from, to) / theirs
    }
}

fn miner(lane: usize, trace: Trace) -> Miner {
    Miner { lane, trace, stamp: Stamp::Clock, easier_than: None }
}

/// `rate` on `lane` for `on` minutes in every `period`, from day 1 to day 4.
fn hopper(lane: usize, rate: f64, on: f64, period: f64) -> Miner {
    let mut trace = vec![];
    let mut at = DAY;
    while at < 4.0 * DAY {
        trace.push((at, rate));
        trace.push((at + on * 60.0, 0.0));
        at += period * 60.0;
    }
    miner(lane, trace)
}

fn steady() -> Vec<Miner> {
    (0..LANES).map(|l| miner(l, vec![(0.0, 1.0)])).collect()
}

struct Scenario {
    name: &'static str,
    miners: Vec<Miner>,
    days: f64,
    window: (f64, f64),
    /// The moment recovery is counted from, in seconds.
    settle_from: f64,
    /// A lane that comes back at this second, to count its blocks in the next 3 hours.
    back: Option<(usize, f64)>,
    seed: u64,
}

fn scenarios() -> Vec<Scenario> {
    let mut out = vec![];
    let mut add = |name, miners: Vec<Miner>, days: f64, window: (f64, f64), settle_from: f64, back: Option<(usize, f64)>| {
        let seed = 0x5eed_0000 + out.len() as u64 * 7_919;
        out.push(Scenario { name, miners, days, window, settle_from, back, seed });
    };
    add("steady", steady(), 4.0, (DAY, 4.0 * DAY), DAY, None);

    // Extra sha256d hashrate for a day, then gone.
    let rental = |times: f64| {
        let mut m = steady();
        m.push(miner(0, vec![(DAY, times - 1.0), (2.0 * DAY, 0.0)]));
        m
    };
    add("sha256d x10 arrives", rental(10.0), 4.0, (DAY, 2.0 * DAY), DAY, None);
    add("sha256d x10 leaves", rental(10.0), 4.0, (2.0 * DAY, 3.0 * DAY), 2.0 * DAY, None);
    add("sha256d x100 arrives", rental(100.0), 4.0, (DAY, 2.0 * DAY), DAY, None);
    add("sha256d x100 leaves", rental(100.0), 4.0, (2.0 * DAY, 3.0 * DAY), 2.0 * DAY, None);
    add("sha256d x13000 leaves", rental(13_000.0), 4.0, (2.0 * DAY, 3.0 * DAY), 2.0 * DAY, None);

    // Lanes at zero and back.
    let gone = |lanes: &[usize], back: f64| (0..LANES).map(|l| miner(l, if lanes.contains(&l) { vec![(0.0, 1.0), (DAY, 0.0), (back, 1.0)] } else { vec![(0.0, 1.0)] })).collect::<Vec<_>>();
    let six = DAY + 6.0 * HOUR;
    add("scrypt at zero for 6 h", gone(&[2], six), 3.0, (DAY, six), DAY, None);
    add("scrypt back after 6 h", gone(&[2], six), 3.0, (six, six + 6.0 * HOUR), six, Some((2, six)));
    add("qpow, scrypt at zero 6 h", gone(&[1, 2], six), 3.0, (DAY, six), DAY, None);
    add("qpow, scrypt back after 6 h", gone(&[1, 2], six), 3.0, (six, six + 6.0 * HOUR), six, Some((2, six)));
    add("scrypt back after 1 d", gone(&[2], 2.0 * DAY), 4.0, (2.0 * DAY, 3.0 * DAY), 2.0 * DAY, Some((2, 2.0 * DAY)));
    let m = (0..LANES).map(|l| miner(l, vec![(0.0, 1.0), (DAY, 0.01)])).collect();
    add("all lanes to 1 %", m, 4.0, (DAY, 3.0 * DAY), DAY, None);

    // Hoppers on sha256d from day 1 to day 4: rate, minutes on, period in minutes.
    for (name, rate, on, period) in [("hop x10, 5 of 15 min", 10.0, 5.0, 15.0), ("hop x10, 10 of 30 min", 10.0, 10.0, 30.0), ("hop x10, 1 h of 4 h", 10.0, 60.0, 240.0), ("hop x100, 5 of 15 min", 100.0, 5.0, 15.0)] {
        let mut m = steady();
        m.push(hopper(0, rate, on, period));
        add(name, m, 5.0, (DAY, 4.0 * DAY), 4.0 * DAY, None);
    }
    for (name, x) in [("x10 while easier than 1x", 1.0), ("x10 while easier than 0.7x", 0.7)] {
        let mut m = steady();
        m.push(Miner { easier_than: Some(x), ..miner(0, vec![(DAY, 10.0), (4.0 * DAY, 0.0)]) });
        add(name, m, 5.0, (DAY, 4.0 * DAY), 4.0 * DAY, None);
    }

    // Header times at the allowed limits.
    let mut m = steady();
    m[0].stamp = Stamp::Ahead;
    add("sha256d stamps +limit", m, 4.0, (DAY, 4.0 * DAY), DAY, None);
    let mut m = steady();
    m[0].stamp = Stamp::Floor;
    add("sha256d stamps earliest", m, 4.0, (DAY, 4.0 * DAY), DAY, None);
    let mut m = steady();
    for x in m.iter_mut() {
        x.stamp = Stamp::Ahead;
    }
    add("all stamp +limit", m, 4.0, (DAY, 4.0 * DAY), DAY, None);
    let mut m = steady();
    m.push(Miner { stamp: Stamp::Ahead, ..hopper(0, 10.0, 5.0, 15.0) });
    add("hop x10 5/15, +limit", m, 5.0, (DAY, 4.0 * DAY), 4.0 * DAY, None);

    // Launch: wrong or unknown starting difficulty, volatile hashrate.
    let m = (0..LANES).map(|l| miner(l, vec![(0.0, 0.001)])).collect();
    add("start 1000x too hard", m, 3.0, (0.0, DAY), 0.0, None);
    let m = (0..LANES).map(|l| miner(l, vec![(0.0, 2_000.0)])).collect();
    add("all start 2000x too easy", m, 3.0, (0.0, DAY), 0.0, None);
    let m = vec![miner(0, vec![(0.0, 30.0)]), miner(1, vec![(0.0, 0.05)]), miner(2, vec![(3.0 * HOUR, 3.0)])];
    add("launch: x30, x0.05, late x3", m, 3.0, (0.0, DAY), 0.0, Some((2, 3.0 * HOUR)));
    let mut rng = Rng(0x0517_a7e1);
    let m = (0..LANES)
        .map(|l| {
            let steps = (0..216).map(|i| (i as f64 * 1_200.0, 10f64.powf(rng.unit() * 2.0 - 1.0))).collect();
            miner(l, steps)
        })
        .collect();
    add("volatile 0.1x-10x per 20 min", m, 3.0, (0.0, 3.0 * DAY), 0.0, None);

    // Launch swings: start off by a measured factor, a rented burst, wild first hours.
    for (name, x) in [("start 4x too hard", 0.25), ("start 30x too hard", 1.0 / 30.0), ("all start 4x too easy", 4.0), ("all start 100x too easy", 100.0)] {
        let m = (0..LANES).map(|l| miner(l, vec![(0.0, x)])).collect();
        add(name, m, 3.0, (0.0, DAY), 0.0, None);
    }
    let mut m = steady();
    m.push(miner(0, vec![(DAY, 99.0), (DAY + 1_800.0, 0.0)]));
    add("sha256d x100 for 30 min", m, 3.0, (DAY, DAY + 6.0 * HOUR), DAY + 1_800.0, None);
    let mut rng = Rng(0x1a0c_4e55);
    let m = (0..LANES)
        .map(|l| {
            let mut steps: Trace = (0..36).map(|i| (i as f64 * 600.0, 10f64.powf(rng.unit() * 4.0 - 2.0))).collect();
            steps.push((6.0 * HOUR, 1.0));
            miner(l, steps)
        })
        .collect();
    add("launch 0.01x-100x per 10 min", m, 3.0, (0.0, 6.0 * HOUR), 6.0 * HOUR, None);
    out
}

fn line(rules: &str, run: &Run, s: &Scenario) -> String {
    let st = run.stats(s.window.0, s.window.1);
    let (slow, fast, worst) = run.chain_pace(s.window.0, s.window.1);
    let all = [0, 1, 2].map(|l| run.count(Some(l), 0.0, run.end) / run.count(None, 0.0, run.end) * 100.0);
    let last = [0, 1, 2].map(|l| run.count(Some(l), run.end - DAY, run.end) / run.count(None, run.end - DAY, run.end) * 100.0);
    let mut extra = String::new();
    if s.miners.len() > LANES {
        let hopper = s.miners.len() - 1;
        extra = format!(" | gain {:.2}, residents {:.0} %", run.gain(&s.miners, hopper, s.window.0, s.window.1), (run.count(Some(0), s.window.0, s.window.1) - run.mined_by(hopper, s.window.0, s.window.1)) / ((s.window.1 - s.window.0) / 90.0) * 100.0);
    }
    if let Some((lane, at)) = s.back {
        extra = format!(" | back: {:.0} blocks in 3 h, {:.0} in the first 10 min", run.count(Some(lane), at, at + 3.0 * HOUR), run.count(Some(lane), at, at + 600.0));
    }
    format!(
        "{:<28} | {rules:<22} | {:>5.1} | {:>4.2} | {:>6.0} | {:>5.1} | {:>4.1} | {:>4.0} | {:>5.1}-{:<5.1} | {:>4.0} {:>4.0} {:>6.0} | {:>5.0} {:>5.0} | {:>5.1} | {:>4.1}/{:>4.1}/{:>4.1} | {:>4.1}/{:>4.1}/{:>4.1} | {:>4.1}/{:>4.1}/{:>4.1}{extra}",
        s.name,
        st.mean_gap,
        st.gap_cv,
        st.worst_gap,
        st.issued,
        run.orphaned(s.window.0, s.window.1),
        st.worst_hour_issued,
        st.worst_day_issued.0,
        st.worst_day_issued.1,
        slow,
        fast,
        worst,
        run.settle20(s.settle_from),
        run.settle_hold(s.settle_from),
        run.recovery(s.settle_from),
        st.share[0],
        st.share[1],
        st.share[2],
        all[0],
        all[1],
        all[2],
        last[0],
        last[1],
        last[2],
    )
}

const HEAD: &str = "scenario                     | rules                  | gap s | cv   | worst  | iss % | orph | maxh | day min-max | slow fast expgap | 20%m  hold | 2x h  | share window     | share whole run  | share last day";

/// A private branch against the honest chain from a common tip.
struct Attack {
    name: &'static str,
    /// Honest hashrate per lane.
    honest: [f64; LANES],
    /// Attacker hashrate `(lane, rate)`, in the same unit.
    attacker: Vec<(usize, f64)>,
    warm_days: f64,
}

fn attacks() -> Vec<Attack> {
    let even = [1.0; LANES];
    let thin = [1.0, 1.0, 0.001];
    let a = |name, honest, attacker: &[(usize, f64)], warm_days| Attack { name, honest, attacker: attacker.to_vec(), warm_days };
    vec![
        a("one lane at 3x", even, &[(0, 3.0)], 2.0),
        a("one lane at 10x", even, &[(0, 10.0)], 2.0),
        a("one lane at 1000x", even, &[(0, 1_000.0)], 2.0),
        a("two lanes at 1.3x each", even, &[(0, 1.3), (1, 1.3)], 2.0),
        a("two lanes at 1.6x each", even, &[(0, 1.6), (1, 1.6)], 2.0),
        a("two lanes at 2x each", even, &[(0, 2.0), (1, 2.0)], 2.0),
        a("thin lane alone, 1000x of it", thin, &[(2, 1.0)], 6.0),
        a("thin lane + 0.4x of a second", thin, &[(2, 1.0), (0, 0.4)], 6.0),
        a("thin lane + 0.8x of a second", thin, &[(2, 1.0), (0, 0.8)], 6.0),
        a("thin lane + 1.2x of a second", thin, &[(2, 1.0), (0, 1.2)], 6.0),
        a("thin lane + 1.6x of a second", thin, &[(2, 1.0), (0, 1.6)], 6.0),
        a("thin lane + 3x of a second", thin, &[(2, 1.0), (0, 3.0)], 6.0),
        a("3 h in: one lane at 1000x", even, &[(0, 1_000.0)], 0.125),
        a("3 h in: two lanes at 1.6x each", even, &[(0, 1.6), (1, 1.6)], 0.125),
        a("3 h in: two lanes at 2x each", even, &[(0, 2.0), (1, 2.0)], 0.125),
        a("3 h in: thin + 1.2x of a second", thin, &[(2, 1.0), (0, 1.2)], 0.125),
    ]
}

/// Share of `trials` in which the private branch outweighs the honest chain within `hours`
/// once the honest chain has added `depth` blocks, in percent, for each of `depths`. Each
/// trial forks later than the previous one (20 minutes, or less over a short warm-up, the
/// forks spanning at most half of it): how many of the latest 12 blocks the attacked family
/// holds at the fork decides most short races, so one fork point would measure one history.
fn attack_rates<R: Rules>(rules: R, a: &Attack, depths: &[usize], hours: f64, trials: u64) -> Vec<f64> {
    let honest: Vec<Miner> = (0..LANES).map(|l| miner(l, vec![(0.0, a.honest[l])])).collect();
    let mut warm = Tip::new(rules, 0xa77ac);
    warm.advance(&honest, a.warm_days * DAY);
    // The earliest stamps leave the branch the most room under the family bound.
    let private: Vec<Miner> = a.attacker.iter().map(|(lane, rate)| Miner { stamp: Stamp::Floor, ..miner(*lane, vec![(0.0, *rate)]) }).collect();
    let mut wins = vec![0u64; depths.len()];
    for trial in 0..trials {
        if trial > 0 {
            let next = warm.t + (a.warm_days * DAY / 2.0 / trials as f64).min(1_200.0);
            warm.advance(&honest, next);
        }
        let fork = warm.t;
        let (mut h, mut p) = (warm.clone(), warm.clone());
        h.rng = Rng(0x1000 + trial * 2 + 1);
        p.rng = Rng(0x9000_0000 + trial * 2 + 1);
        let ours = h.advance(&honest, fork + hours * HOUR);
        let theirs = p.advance(&private, fork + hours * HOUR);
        let base = warm.rules.score();
        // The honest score when its `depth`-th block arrives and after each later one.
        for (d, depth) in depths.iter().enumerate() {
            let won = ours.blocks.iter().enumerate().skip(depth.saturating_sub(1)).any(|(i, b)| {
                let until = ours.blocks.get(i + 1).map_or(fork + hours * HOUR, |n| n.at);
                theirs.blocks.iter().take_while(|x| x.at < until).last().map_or(base, |x| x.score) > b.score
            });
            wins[d] += u64::from(won);
        }
    }
    wins.iter().map(|w| *w as f64 / trials as f64 * 100.0).collect()
}

/// Checksum of targets and family bounds over a fixed sequence of 9,000 blocks in which one
/// family is absent for 4,500.
fn trace<R: Rules>(mut rules: R) -> (u64, u64) {
    let mut rng = Rng(0x7ace | 1);
    let mut time = G;
    let mut sum = (0u64, 0u64);
    for i in 0..9_000u64 {
        let mut lane = (rng.unit() * 3.0) as usize;
        if (2_000..6_500).contains(&i) && lane == 2 {
            lane = 0;
        }
        time += 1 + (rng.unit() * 100.0) as u64;
        let bound = rules.min_time(lane);
        time = time.max(bound.unwrap_or(0));
        let target = rules.target(lane, time);
        sum.0 = sum.0.rotate_left(7) ^ target.limbs().iter().fold(0, |a, l| a ^ l);
        sum.1 = sum.1.rotate_left(5) ^ bound.unwrap_or(1);
        rules.accept(lane, time);
    }
    sum
}

/// [`Before`] gives the targets and bounds of the code it copies: the expected values were
/// printed by the functions of master ca67f97 on the same sequence.
#[test]
fn the_copy_of_the_replaced_rules_matches_them() {
    assert_eq!(trace(Before::new(work_params(7_200, 300, 30))), MASTER_TRACE);
}

const MASTER_TRACE: (u64, u64) = (0x42f4_1b2a_3fa2_8df1, 0x26ab_5078_43bb_f0d4);

/// [`CHOSEN`] is the simulator's copy of the main and test rules of `work`.
#[test]
fn the_chosen_variant_is_the_main_rule() {
    let p = work_params(MAINNET_HALF_LIFE, MAINNET_FUTURE_LIMIT, MAINNET_FAMILY_MIN_SPACING);
    assert_eq!((p.active_window(), p.kept_silence()), (600, 1_200));
    assert_eq!(trace(Main::new(p)), trace(CHOSEN.rules()));
}

/// Propagation delay of a block to the other miners in the report, seconds.
const DELAY: f64 = 3.0;

#[derive(Clone, Copy)]
enum Variant {
    Asert(Knobs),
    /// LWMA over this many blocks of the family, the active window of the rules.
    #[allow(dead_code)]
    Lwma(usize),
}

const fn knobs(down: u64, up: u64) -> Knobs {
    Knobs { down, up, knee: (0, 0), tau: 0, window: 600, keep: 2 * down, floor: 1, launch: (0, 0), stall: false, cap: false, grace: 0 }
}

const fn knee(at: u64, fast: u64, tau: u64, grace: u64) -> Knobs {
    Knobs { knee: (at, fast), tau, stall: true, cap: true, grace, keep: 1_200, ..knobs(600, 600) }
}

impl Variant {
    fn name(self) -> String {
        let m = |x: u64| if x % 3_600 == 0 { format!("{}h", x / 3_600) } else if x % 60 == 0 { format!("{}m", x / 60) } else { format!("{x}s") };
        match self {
            Variant::Asert(k) => {
                let mut s = if k.up == k.down { format!("H{}", m(k.down)) } else { format!("H{}/{}", m(k.down), m(k.up)) };
                if k.knee.1 > 0 {
                    s += &format!(" N{}/{}", m(k.knee.0), m(k.knee.1));
                    if k.tau > 0 {
                        s += &format!(" A{}", m(k.tau));
                    }
                }
                if k.window != 600 || k.keep != 2 * k.down || k.floor != 1 {
                    s += &format!(" W{} K{} G{}", m(k.window), m(k.keep), k.floor);
                }
                if k.grace > 0 {
                    s += &format!(" g{}", m(k.grace));
                }
                if k.launch.0 > 0 {
                    s += &format!(" L{}@{}", m(k.launch.1), m(k.launch.0));
                }
                if k.stall {
                    s += " S";
                }
                s
            }
            Variant::Lwma(n) => format!("lwma {n}"),
        }
    }

    fn rules(self) -> Main {
        let Variant::Asert(k) = self else { unreachable!() };
        Main::with(work_params(k.down, MAINNET_FUTURE_LIMIT, 45), k)
    }

    fn run(self, s: &Scenario) -> Run {
        let end = s.days * DAY;
        match self {
            Variant::Lwma(n) => Tip::delayed(Lwma::new(work_params(MAINNET_HALF_LIFE, MAINNET_FUTURE_LIMIT, 45), n), s.seed, DELAY).advance(&s.miners, end),
            _ => Tip::delayed(self.rules(), s.seed, DELAY).advance(&s.miners, end),
        }
    }

    fn attack(self, a: &Attack) -> Vec<f64> {
        match self {
            Variant::Lwma(n) => attack_rates(Lwma::new(work_params(MAINNET_HALF_LIFE, MAINNET_FUTURE_LIMIT, 45), n), a, &[6, 20], 3.0, 100),
            _ => attack_rates(self.rules(), a, &[6, 20], 3.0, 100),
        }
    }
}

/// The master rules (mn-diff2): 10 min half-life both ways, 10 min active window, 2
/// half-lives kept, gap counting at least 2 families.
const MASTER: Variant = Variant::Asert(knobs(600, 600));
/// The rules of this branch, as `work` has them for main and test: a knee of 10 min, 60 s
/// beyond it, the anchor following over an hour, stalls kept.
const CHOSEN: Variant = Variant::Asert(knee(600, 60, 3_600, 0));

const VARIANTS: [Variant; 12] = [
    MASTER,
    CHOSEN,
    Variant::Asert(knobs(300, 300)),
    Variant::Asert(knobs(200, 200)),
    Variant::Asert(knobs(600, 200)),
    Variant::Asert(Knobs { stall: true, launch: (86_400, 120), keep: 1_200, ..knobs(600, 600) }),
    Variant::Asert(knee(600, 60, 0, 0)),
    Variant::Asert(knee(600, 45, 3_600, 0)),
    Variant::Asert(knee(600, 30, 3_600, 0)),
    Variant::Asert(knee(600, 60, 1_800, 0)),
    Variant::Asert(knee(600, 60, 7_200, 0)),
    Variant::Asert(knee(600, 60, 3_600, 360)),
];

#[test]
#[ignore = "report: cargo test --release -p z0-mining --test difficulty_sim report -- --ignored --nocapture"]
fn report() {
    println!("{HEAD}");
    for s in scenarios() {
        let lines: Vec<String> = std::thread::scope(|scope| {
            let jobs: Vec<_> = VARIANTS.iter().map(|v| scope.spawn(|| line(&v.name(), &v.run(&s), &s))).collect();
            jobs.into_iter().map(|j| j.join().unwrap()).collect()
        });
        for l in lines {
            println!("{l}");
        }
    }
    let steady = &scenarios()[0];
    for delay in [0.0, 2.0, 3.0, 5.0] {
        let cells: Vec<String> = VARIANTS.iter().map(|v| {
            let Variant::Asert(_) = v else { return String::new() };
            let run = Tip::delayed(v.rules(), steady.seed, delay).advance(&steady.miners, steady.days * DAY);
            format!("{} {:.2}", v.name(), run.orphaned(DAY, steady.days * DAY))
        }).collect();
        println!("steady orphans % at {delay} s | {}", cells.join(" | "));
    }
}

#[test]
#[ignore = "report: cargo test --release -p z0-mining --test difficulty_sim fork_report -- --ignored --nocapture"]
fn fork_report() {
    let attacked = VARIANTS;
    println!("private branch wins, % of 100 trials within 3 h, depth 6 / depth 20 | {}", attacked.map(|v| v.name()).join(" | "));
    for a in attacks() {
        let cells: Vec<String> = std::thread::scope(|scope| {
            let jobs: Vec<_> = attacked.iter().map(|v| scope.spawn(|| v.attack(&a))).collect();
            jobs.into_iter().map(|j| j.join().unwrap()).map(|r| format!("{:>4.0} {:>4.0}", r[0], r[1])).collect()
        });
        println!("{:<30} | {}", a.name, cells.join(" | "));
    }
}
