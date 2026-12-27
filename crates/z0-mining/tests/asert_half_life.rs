//! ASERT half-life and future time limit (genesis parameters, `WorkParams::half_life` and
//! `WorkParams::future_limit`): how far the 100-block average strays in steady state, how long
//! the chain takes to settle after a hashrate step, a family leaving or returning and a wrong
//! starting difficulty, and what a miner gains by stamping its blocks as far ahead as allowed.
//!
//! Stochastic model: each family finds blocks as a Poisson process at `hashrate x target / 2^256`
//! per second against its current consensus target (`expected_target`, `family_spacing_at`,
//! `FamilyState::after_block`, as `Chain` applies them, from the parent's header time). Header
//! times are the real time, or the real time plus the limit for a forward-stamping miner, and
//! always after the median of the last 11. A fixed-seed generator keeps every run reproducible.
//! `half_life_report` prints the comparison table (`--ignored --nocapture`).

use z0_mining::parents::ProofFamily;
use z0_mining::treasury::TreasuryParams;
use z0_mining::work::{median_time, MEDIAN_WINDOW};
use z0_mining::{expected_target, family_spacing_at, FamilyParams, FamilyState, WorkParams, U320};

const GENESIS: u64 = 1_800_000_000;
const HOUR: f64 = 3600.0;

fn params(half_life: u64) -> WorkParams {
    let fam = |family| FamilyParams { family, initial_target: U320::pow2(240), easiest_target: U320::pow2(255) };
    WorkParams {
        genesis_time: GENESIS,
        families: vec![fam(ProofFamily::Sha256dAuxPow), fam(ProofFamily::QuantusQpow), fam(ProofFamily::ScryptAuxPow)],
        aux_chain_id: 0x5a30,
        block_spacing: 30,
        half_life,
        future_limit: z0_mining::work::FUTURE_LIMIT,
        family_min_spacing: 0,
        rules_v2_height: 0,
        treasury_end_height: 0,
        parent_split_height: 0,
        tie_rank_height: 0,
        treasury: TreasuryParams::dev(),
    }
}

fn tf(t: U320) -> f64 {
    t.to_le_bytes().unwrap().iter().rev().fold(0.0, |a, b| a * 256.0 + *b as f64)
}

/// Hashrate that mines one block per `secs` at the initial target 2^240 (0 = off).
fn rate(secs: f64) -> f64 {
    if secs > 0.0 {
        2f64.powi(16) / secs
    } else {
        0.0
    }
}

struct Rng(u64);
impl Rng {
    fn unit(&mut self) -> f64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 11) as f64 + 0.5) / (1u64 << 53) as f64
    }
}

struct Sim {
    p: WorkParams,
    /// Real time of the parent.
    time: f64,
    states: Vec<FamilyState>,
    /// Real time of every block.
    times: Vec<f64>,
    /// Header time of every block.
    stamps: Vec<u64>,
    /// Family whose miner stamps its blocks `ahead` seconds into the future.
    cheat: Option<(usize, u64)>,
    count: [u64; 3],
    rng: Rng,
}

impl Sim {
    fn new(half_life: u64, seed: u64) -> Self {
        Sim {
            p: params(half_life),
            time: GENESIS as f64,
            states: vec![FamilyState::genesis(GENESIS); 3],
            times: vec![GENESIS as f64],
            stamps: vec![GENESIS],
            cheat: None,
            count: [0; 3],
            rng: Rng(seed | 1),
        }
    }

    fn run(&mut self, count: usize, secs: &[f64; 3]) {
        for _ in 0..count {
            let parent_stamp = *self.stamps.last().unwrap();
            let speed: Vec<f64> = (0..3).map(|i| rate(secs[i]) * tf(expected_target(&self.p, i, &self.states, parent_stamp)) / 2f64.powi(256)).collect();
            let total: f64 = speed.iter().sum();
            let dt = -self.rng.unit().ln() / total;
            let mut pick = self.rng.unit() * total;
            let mut fam = 0;
            for (i, s) in speed.iter().enumerate() {
                if pick < *s {
                    fam = i;
                    break;
                }
                pick -= s;
                fam = i;
            }
            let spacing = family_spacing_at(&self.p, &self.states, parent_stamp, fam);
            self.time += dt;
            self.count[fam] += 1;
            let ahead = match self.cheat {
                Some((f, a)) if f == fam => a,
                _ => 0,
            };
            let past = &self.stamps[self.stamps.len().saturating_sub(MEDIAN_WINDOW)..];
            let stamp = (self.time as u64 + ahead).max(median_time(past) + 1);
            self.states[fam] = self.states[fam].after_block(&self.p, parent_stamp, stamp, spacing);
            self.stamps.push(stamp);
            self.times.push(self.time);
        }
    }

    /// Non-overlapping 100-block averages from block `from` on.
    fn averages(&self, from: usize) -> Vec<f64> {
        self.times[from..].chunks_exact(101).map(|c| (c[100] - c[0]) / 100.0).collect()
    }

    /// Hours from block `from` until the 500-block average enters 30 s +- 10% and stays there for
    /// the next 3000 blocks.
    fn settle_hours(&self, from: usize) -> f64 {
        let avg = |i: usize| (self.times[i + 500] - self.times[i]) / 500.0;
        let ok = |i: usize| (avg(i) - 30.0).abs() <= 3.0;
        let last = self.times.len() - 3500;
        for i in from..last {
            if ok(i) && (i..i + 3000).step_by(50).all(ok) {
                return (self.times[i + 500] - self.times[from]) / HOUR;
            }
        }
        f64::INFINITY
    }

    /// Largest deviation of the 500-block average from 30 s after block `from`, in percent.
    fn worst(&self, from: usize) -> f64 {
        (from..self.times.len() - 500).step_by(25).map(|i| ((self.times[i + 500] - self.times[i]) / 500.0 / 30.0 - 1.0).abs() * 100.0).fold(0.0, f64::max)
    }
}

/// (std of the 100-block average in percent, share of 100-block averages within +- 10%).
fn spread(avgs: &[f64]) -> (f64, f64) {
    let n = avgs.len() as f64;
    let mean = avgs.iter().sum::<f64>() / n;
    let var = avgs.iter().map(|a| (a - mean).powi(2)).sum::<f64>() / n;
    (var.sqrt() / 30.0 * 100.0, avgs.iter().filter(|a| (*a - 30.0).abs() <= 3.0).count() as f64 / n * 100.0)
}

struct Row {
    steady: [(f64, f64); 3],
    step_settle: f64,
    step_worst: f64,
    leave_worst: f64,
    return_settle: f64,
    return_worst: f64,
    start_settle: f64,
}

fn measure(half_life: u64) -> Row {
    let on = 90.0;
    // Steady state: families on schedule (1, 2, 3 active), each with its own seed.
    let steady = [([30.0, 0.0, 0.0], 3), ([60.0, 60.0, 0.0], 5), ([on, on, on], 7)].map(|(secs, seed)| {
        let mut s = Sim::new(half_life, seed);
        s.run(150_000, &secs);
        spread(&s.averages(30_000))
    });
    // 10x hashrate step on one family of three.
    let mut s = Sim::new(half_life, 11);
    s.run(20_000, &[on, on, on]);
    let at = s.times.len() - 1;
    s.run(40_000, &[on / 10.0, on, on]);
    let (step_settle, step_worst) = (s.settle_hours(at), s.worst(at));
    // A family leaves (QPoW off), then returns after a day away from the window.
    let mut s = Sim::new(half_life, 13);
    s.run(20_000, &[on, on, on]);
    let at = s.times.len() - 1;
    s.run(9_000, &[on, 0.0, on]);
    let leave_worst = s.worst(at);
    let at = s.times.len() - 1;
    s.run(40_000, &[on, on, on]);
    let (return_settle, return_worst) = (s.settle_hours(at), s.worst(at));
    // Launch with the real hashrate 10x below what the initial targets assume.
    let mut s = Sim::new(half_life, 17);
    s.run(40_000, &[on * 10.0, on * 10.0, on * 10.0]);
    let start_settle = s.settle_hours(0);
    Row { steady, step_settle, step_worst, leave_worst, return_settle, return_worst, start_settle }
}

/// One family of three (a third of the blocks honestly) stamps every block `ahead` seconds into
/// the future: (its share of the blocks in percent, the chain's mean spacing in seconds), after
/// the first day.
fn forward_stamping(half_life: u64, ahead: u64) -> (f64, f64) {
    let mut s = Sim::new(half_life, 19);
    s.cheat = Some((0, ahead));
    s.run(3_000, &[90.0; 3]);
    let (start, c0) = (s.times.len() - 1, s.count);
    s.run(60_000, &[90.0; 3]);
    let mine = (s.count[0] - c0[0]) as f64;
    let all: f64 = (0..3).map(|i| (s.count[i] - c0[i]) as f64).sum();
    (mine / all * 100.0, (s.times[s.times.len() - 1] - s.times[start]) / all)
}

#[test]
#[ignore = "report: cargo test --release --test asert_half_life -- --ignored --nocapture"]
fn half_life_report() {
    println!("half-life | 100-block avg std % (1/2/3 fam) | within +-10 % | 10x step: settle h, worst % | leave: worst % | return: settle h, worst % | start 10x slow: settle h | stamping +300 s: share %, spacing s | +900 s: share %, spacing s | +7200 s: share %, spacing s");
    for (name, h) in [("1 h", 3_600), ("2 h", 7_200), ("6 h", 21_600), ("12 h", 43_200), ("2 d", 172_800)] {
        let r = measure(h);
        let (a, b, c) = (forward_stamping(h, 300), forward_stamping(h, 900), forward_stamping(h, 7_200));
        println!(
            "{name:>5} | {:.1} / {:.1} / {:.1} | {:.0} / {:.0} / {:.0} | {:.1}, {:.0} | {:.0} | {:.1}, {:.0} | {:.1} | {:.1}, {:.2} | {:.1}, {:.2} | {:.1}, {:.2}",
            r.steady[0].0, r.steady[1].0, r.steady[2].0, r.steady[0].1, r.steady[1].1, r.steady[2].1, r.step_settle, r.step_worst, r.leave_worst, r.return_settle, r.return_worst, r.start_settle, a.0, a.1, b.0, b.1, c.0, c.1
        );
    }
}

/// The main and test values (1 h, 300 s) against the 2-day half-life the dev networks keep.
/// Measured (release, these seeds) in the report: `half_life_report`.
#[test]
fn the_main_half_life_keeps_the_average_and_settles_faster_than_two_days() {
    let r = measure(z0_mining::work::MAINNET_HALF_LIFE);
    let slow = measure(172_800);
    for (i, (std, within)) in r.steady.iter().enumerate() {
        // Poisson alone gives 10% for a 100-block average; the feedback adds little.
        assert!(*std < 11.5 && *within > 65.0, "{} families: std {std:.1}%, within {within:.0}%", i + 1);
    }
    assert!(r.step_settle < 30.0 && r.step_settle * 4.0 < slow.step_settle, "10x step settles in {:.1} h ({:.1} h at 2 d)", r.step_settle, slow.step_settle);
    assert!(r.return_settle < 30.0 && r.return_settle * 4.0 < slow.return_settle, "a returning family settles in {:.1} h ({:.1} h at 2 d)", r.return_settle, slow.return_settle);
    assert!(r.start_settle < 72.0 && r.start_settle * 4.0 < slow.start_settle, "a 10x wrong start settles in {:.1} h ({:.1} h at 2 d)", r.start_settle, slow.start_settle);
    // Stamping 5 minutes ahead neither speeds the chain up nor wins a forward stamper more
    // than a point of share.
    let (share, spacing) = forward_stamping(z0_mining::work::MAINNET_HALF_LIFE, z0_mining::work::MAINNET_FUTURE_LIMIT);
    assert!(share < 34.5 && (spacing - 30.0).abs() < 0.6, "forward stamping: share {share:.1}%, spacing {spacing:.2} s");
}
