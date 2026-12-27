//! 30 s overall block time with 1, 2 or 3 active proof families.
//!
//! Each family's ASERT spaces its blocks `block_spacing x active families` apart, where a family
//! is active until `WorkParams::active_window` seconds pass without one of its blocks. The simulation below
//! is a deterministic fluid model of mining: family f accumulates `hashrate / work(target)` blocks
//! per second against its current target, and the first family to reach one whole block mines
//! the next block. Targets come only from the consensus functions (`expected_target`,
//! `family_spacing_at`, `FamilyState::after_block`), exactly as `Chain` applies them.

use z0_mining::parents::ProofFamily;
use z0_mining::treasury::TreasuryParams;
use z0_mining::work::{is_active, states_after_block};
use z0_mining::{active_families, asert, expected_target, family_spacing_at, FamilyParams, FamilyState, WorkParams, U320};

const GENESIS: u64 = 1_800_000_000;

fn params() -> WorkParams {
    let fam = |family| FamilyParams { family, initial_target: U320::pow2(240), easiest_target: U320::pow2(255) };
    WorkParams {
        genesis_time: GENESIS,
        families: vec![fam(ProofFamily::Sha256dAuxPow), fam(ProofFamily::QuantusQpow), fam(ProofFamily::ScryptAuxPow)],
        aux_chain_id: 0x5a30,
        block_spacing: 30,
        half_life: z0_mining::work::HALF_LIFE,
        future_limit: z0_mining::work::FUTURE_LIMIT,
        family_min_spacing: 0,
        rules_v2_height: 0,
        treasury_end_height: 0,
        parent_split_height: 0,
        tie_rank_height: 0,
        treasury: TreasuryParams::dev(),
    }
}

/// Target as a float (exact enough for rates).
fn tf(t: U320) -> f64 {
    t.to_le_bytes().unwrap().iter().rev().fold(0.0, |a, b| a * 256.0 + *b as f64)
}

/// Hashes per second at which a family mines one block per `secs` at the initial target 2^240.
fn rate(secs: f64) -> f64 {
    2f64.powi(16) / secs
}

struct Sim {
    p: WorkParams,
    height: u64,
    /// Exact chain time (the headers carry its floor).
    time: f64,
    states: Vec<FamilyState>,
    progress: Vec<f64>,
    /// (height, time, family) of every block.
    blocks: Vec<(u64, f64, usize)>,
}

impl Sim {
    fn new() -> Self {
        let p = params();
        let n = p.families.len();
        Sim { p, height: 0, time: GENESIS as f64, states: vec![FamilyState::genesis(GENESIS); n], progress: vec![0.0; n], blocks: vec![] }
    }

    fn target(&self, fam: usize) -> U320 {
        expected_target(&self.p, fam, &self.states, self.time as u64)
    }

    /// Mines `count` blocks with the given hashrates (0 = the family is not mining).
    fn run(&mut self, count: usize, hashrates: &[f64]) {
        for _ in 0..count {
            // Blocks per second of each family at its current target.
            let speed: Vec<f64> = (0..hashrates.len()).map(|i| hashrates[i] * tf(self.target(i)) / 2f64.powi(256)).collect();
            let (fam, dt) = (0..speed.len())
                .filter(|&i| speed[i] > 0.0)
                .map(|i| (i, (1.0 - self.progress[i]) / speed[i]))
                .min_by(|a, b| a.1.partial_cmp(&b.1).unwrap())
                .expect("some family mines");
            for i in 0..speed.len() {
                self.progress[i] += speed[i] * dt;
            }
            self.progress[fam] = 0.0;
            let parent = self.time as u64;
            self.time += dt;
            self.states = states_after_block(&self.p, &self.states, parent, fam, self.time as u64, 1);
            self.height += 1;
            self.blocks.push((self.height, self.time, fam));
        }
    }

    /// Average chain block time over the last `n` blocks.
    fn avg(&self, n: usize) -> f64 {
        let b = &self.blocks[self.blocks.len() - n - 1..];
        (b[n].1 - b[0].1) / n as f64
    }

    fn active(&self) -> u64 {
        self.states.iter().filter(|s| is_active(&self.p, s, self.time as u64)).count() as u64
    }
}

fn near(avg: f64, want: f64, tol: f64) -> bool {
    (avg - want).abs() <= want * tol
}

#[test]
fn active_family_window_and_spacing() {
    let p = params();
    let window = p.active_window();
    assert_eq!(window, 600);
    let st = |last: &[Option<u64>]| -> Vec<FamilyState> {
        last.iter().map(|l| l.map_or(FamilyState::genesis(GENESIS), |t| FamilyState { blocks: 1, time: t, mark: t, lag: 0, anchor: 0, offset: 0 })).collect()
    };
    // Nobody has mined: every family counts until the window has passed since the genesis.
    assert_eq!(family_spacing_at(&p, &st(&[None, None, None]), GENESIS, 1), 90);
    assert_eq!(family_spacing_at(&p, &st(&[None, None, None]), GENESIS + window - 1, 1), 90);
    assert_eq!(family_spacing_at(&p, &st(&[None, None, None]), GENESIS + window, 1), 30);
    // The window holds header times parent - 599 ..= parent.
    let parent = GENESIS + 10 * window;
    let edge = parent - (window - 1);
    assert_eq!(active_families(&p, &st(&[Some(parent), Some(edge), None]), parent, 0), 2);
    assert_eq!(active_families(&p, &st(&[Some(parent), Some(edge - 1), None]), parent, 0), 1);
    // The mining family counts itself even when silent; 1, 2 and 3 active.
    assert_eq!(family_spacing_at(&p, &st(&[Some(parent), Some(edge - 1), None]), parent, 2), 60);
    assert_eq!(family_spacing_at(&p, &st(&[Some(parent), Some(parent - 30), None]), parent, 2), 90);
    assert_eq!(family_spacing_at(&p, &st(&[Some(parent), Some(parent - 30), Some(parent - 60)]), parent, 0), 90);
}

#[test]
fn a_silent_family_eases_fast_beyond_the_knee_and_keeps_two_half_lives_of_lag() {
    let p = params();
    let (initial, easiest, h, keep) = (p.families[1].initial_target, p.families[1].easiest_target, p.half_life, p.kept_silence());
    assert_eq!((keep, p.knee(), p.anchor_time()), (2 * h, h, 6 * h));
    let states = vec![FamilyState::genesis(GENESIS); 3];
    assert_eq!(expected_target(&p, 1, &states, GENESIS), initial);
    // Within the knee the target eases at the half-life, beyond it ten times as fast.
    assert_eq!(expected_target(&p, 1, &states, GENESIS + h / 8), asert(initial, (h / 8) as i128, 0, 0, h, easiest));
    assert_eq!(expected_target(&p, 1, &states, GENESIS + h), initial.checked_shl(1).unwrap());
    assert_eq!(expected_target(&p, 1, &states, GENESIS + h + h / 10), initial.checked_shl(2).unwrap());
    // The first block after a long absence is judged with all of it. Its schedule keeps two
    // half-lives of lag, and the anchor moves there with the easing the lag had.
    let late = GENESIS + 6 * h;
    let after = states[1].after_block(&p, late, late + 5, 60);
    let lag = keep as i64 - 60;
    let offset = p.stretched(lag as i128) as i64 - lag;
    assert_eq!(after, FamilyState { blocks: 1, time: late + 5, mark: late, lag, anchor: lag, offset });
    let mut next = states.clone();
    next[1] = after;
    assert_eq!(expected_target(&p, 1, &next, late), asert(initial, p.stretched(lag as i128), 0, 0, h, easiest));
    // From there it moves at the half-life again.
    assert_eq!(expected_target(&p, 1, &next, late + h / 2), asert(initial, p.stretched(lag as i128) + (h / 2) as i128, 0, 0, h, easiest));
}

#[test]
fn a_stall_is_kept_whole_by_every_family() {
    let p = params();
    let states = vec![FamilyState::genesis(GENESIS); 3];
    let parent = GENESIS + 60;
    let time = parent + p.stall_grace() + 5_000;
    let at = z0_mining::reference_time(&p, parent, time);
    assert_eq!(at, parent + 5_000);
    let next = states_after_block(&p, &states, parent, 0, time, 1);
    for f in 1..3 {
        assert_eq!((next[f].mark, next[f].lag), (GENESIS + 5_000, 5_000));
        assert_eq!(expected_target(&p, f, &next, at), expected_target(&p, f, &states, at));
    }
    let spacing = family_spacing_at(&p, &states, parent, 0) as i64;
    assert_eq!(next[0].lag, 60 + 5_000 - spacing);
}

/// Mine with the given rates (seconds per block at the initial target, 0 = off) until settled,
/// then return the average chain spacing over the last 4000 blocks.
fn settle(sim: &mut Sim, secs: &[f64], blocks: usize) -> f64 {
    let rates: Vec<f64> = secs.iter().map(|&s| if s > 0.0 { rate(s) } else { 0.0 }).collect();
    sim.run(blocks, &rates);
    sim.avg(4000)
}

#[test]
fn thirty_seconds_with_one_two_or_three_families() {
    // Hashrates far from what the initial target expects (4x to 1/4x): ASERT moves each target
    // until the chain runs at 30 s overall.
    for (secs, active) in [
        (vec![22.5, 0.0, 0.0], 1),
        (vec![15.0, 0.0, 240.0], 2),
        (vec![360.0, 22.5, 45.0], 3),
    ] {
        let mut sim = Sim::new();
        let avg = settle(&mut sim, &secs, 60_000);
        assert_eq!(sim.active(), active, "{secs:?}");
        assert!(near(avg, 30.0, 0.03), "{secs:?}: average {avg:.2} s with {active} families");
        // Each mining family carries its share: one block per 30 x active seconds.
        let last: Vec<_> = sim.blocks[sim.blocks.len() - 6000..].to_vec();
        let span = last[last.len() - 1].1 - last[0].1;
        for f in 0..3 {
            if secs[f] > 0.0 {
                let n = last.iter().filter(|b| b.2 == f).count() as f64;
                assert!(near(span / n, 30.0 * active as f64, 0.06), "family {f}: {:.1} s", span / n);
            }
        }
    }
}

#[test]
fn a_family_leaving_and_returning_keeps_thirty_seconds() {
    let mut sim = Sim::new();
    // Three families on schedule.
    let all = [90.0, 90.0, 90.0];
    assert!(near(settle(&mut sim, &all, 20_000), 30.0, 0.03));
    // QPoW stops: for one window (10 minutes, about 13 blocks at 45 s) the other two still
    // space for three, then for two (30 s again).
    let two = [90.0, 0.0, 90.0];
    sim.run(10, &two.map(rate_or_zero));
    assert_eq!(sim.active(), 3);
    assert!(near(sim.avg(10), 45.0, 0.05), "{:.2}", sim.avg(10));
    let before: Vec<U320> = (0..3).map(|f| sim.target(f)).collect();
    sim.run(200, &two.map(rate_or_zero));
    assert_eq!(sim.active(), 2);
    // The spacing change moves the targets gradually: within 2% over these 200 blocks.
    for f in [0, 2] {
        let (a, b) = (tf(before[f]), tf(sim.target(f)));
        assert!((b / a - 1.0).abs() < 0.02, "family {f}: {a} -> {b}");
    }
    assert!(near(settle(&mut sim, &two, 40_000), 30.0, 0.03));
    // QPoW returns with its old hashrate: three active at once, 30 s once settled.
    sim.run(1, &all.map(rate_or_zero));
    let avg = settle(&mut sim, &all, 60_000);
    assert_eq!(sim.active(), 3);
    assert!(near(avg, 30.0, 0.03), "{avg:.2}");
}

fn rate_or_zero(s: f64) -> f64 {
    if s > 0.0 { rate(s) } else { 0.0 }
}

#[test]
fn deterministic_replay() {
    // The same blocks give the same states and targets (the rule reads only chain data).
    let mut a = Sim::new();
    let mut b = Sim::new();
    a.run(5_000, &[rate(60.0), 0.0, rate(120.0)]);
    b.run(5_000, &[rate(60.0), 0.0, rate(120.0)]);
    assert_eq!(a.states, b.states);
    assert_eq!((0..3).map(|f| a.target(f)).collect::<Vec<_>>(), (0..3).map(|f| b.target(f)).collect::<Vec<_>>());
}
