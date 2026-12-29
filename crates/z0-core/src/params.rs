//! Emission parameters per network profile (emission v2).
//!
//! [`EmissionParams::dev`] is the schedule of dev networks without a `profile`: the frozen
//! 240-period table with 21,900-block periods and the 0.5 Z0 long-term subsidy, no premine and
//! no founders' reward. [`EmissionParams::main`] is the mainnet schedule (v2):
//!
//! * hard cap 63,000,000 Z0 on cumulative issuance, no tail emission;
//! * genesis premine 1,890,000 Z0 (3%) to the launch reserve;
//! * founders' reward 1,260,000 Z0 (2%) to each of two founders, paid per block over the first
//!   3,153,600 blocks (three years at 30 s), as separate outputs on top of the base subsidy;
//! * base budget 58,590,000 Z0, paid by a geometric block subsidy that drops 2% every 87,600
//!   blocks, split 60/30/10 like every other profile ([`crate::planned_allocation`]);
//! * from [`UPGRADE_HEIGHT`] (the 2027 upgrade, voted December 2026) the base subsidy restarts
//!   at 8.92 Z0 and drops 1/75 per interval ([`BaseReset`]). The interval and the budget stay,
//!   so the cap does not move; the scheduled issuance is piecewise and the clip is unchanged;
//! * from [`RULES_HEIGHT`] the claim window is seven epochs, and from the epoch after it a
//!   staking claim names the bond's finality voting key and is paid for the key periods that
//!   key voted in the epoch before (`duty_weighted_claims_from`).
//!
//! Every amount is a pure function of the height. Block time and every interval are fields of
//! the profile; the logic never assumes 30 s. Rewards are defined per block, so a change of the
//! block time stretches or compresses the schedule in wall-clock time but keeps every total.
//!
//! # Base subsidy (geometric schedule)
//!
//! Let `M` be the reduction interval, `s_0` the initial subsidy and `s_{k+1} =
//! floor(s_k * num / den)` (iterated floor, `49/50` on main). The block at height `h >= 1` has
//! reward index `i = h - 1` and period `k = floor(i / M)`. The scheduled base issuance before
//! it is `S(h) = M * sum_{j<k} s_j + (i - k*M) * s_k`, and the base subsidy is
//! `min(s_k, budget - S(h))`, or 0 once `S(h) >= budget`. `s_0` is the smallest integer whose
//! iterated-floor series reaches the budget, so the base issuance reaches it exactly (the last
//! block pays the remainder) and every later block pays 0.
//!
//! # Founders' reward
//!
//! With `F` atoms per founder over `N` blocks: `q = floor(F / N)`, `r = F mod N`. Heights
//! `1..=r` pay `q + 1` to each founder, heights `r+1..=N` pay `q`, later heights pay 0. Each
//! founder receives exactly `F`.

use crate::{late_allocation, planned_allocation, Allocation, Amount, ISSUANCE_CAP_ATOMIC, PERIOD_SUBSIDIES_ATOMIC};

/// Where a protocol output goes. The recipients of main and test are genesis values: they
/// come from genesis.json (`z0d genesis`), not from this table, whose slots only name them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecipientSlot {
    /// The profile has no such output.
    None,
    /// Supplied at genesis (genesis.json). Never a valid capability by itself.
    Placeholder(&'static str),
    /// `RecipientCapability::to_bytes()` of the recipient.
    Capability(&'static [u8]),
}

/// Height of the emission reset and the parent reward split: 6 January 2027 00:00 UTC on the
/// 30 s schedule.
pub const UPGRADE_HEIGHT: u64 = 72_000;

/// Height of the other rules of the 2027 upgrade: 2 January 2027 00:00 UTC, the start of epoch
/// 21 and of the first week with weekly keys. The long claim window, votes counted towards
/// claims, the fork-choice tie rank and the new payment circuit start here.
pub const RULES_HEIGHT: u64 = 60_480;

/// First height of the long staking claim window on main: claims for an epoch stay open for
/// [`crate::LONG_CLAIM_WINDOW_EPOCHS`] epochs instead of one, so a wallet opened once a week
/// collects every day. An epoch whose one-epoch window is still open at this height gets the
/// long window too.
pub const LONG_CLAIM_WINDOW_FROM: u64 = RULES_HEIGHT;

/// A restart of a geometric base schedule: from `height` the base subsidy starts over at
/// `initial_atoms` and drops by `ratio` per interval. The interval and the budget stay the
/// profile's, so the series still ends by paying the remainder of the same budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BaseReset {
    pub height: u64,
    pub initial_atoms: u64,
    pub ratio_numerator: u64,
    pub ratio_denominator: u64,
}

/// The base block subsidy rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BaseSchedule {
    /// The dev rule: `table[floor((h-1)/period_blocks)]`, then `long_term_atoms` for ever.
    PeriodTable {
        period_blocks: u64,
        table: &'static [u64],
        long_term_atoms: u64,
    },
    /// The v2 rule: geometric reductions every `interval_blocks`, ending at `budget_atoms`.
    Geometric {
        initial_atoms: u64,
        interval_blocks: u64,
        ratio_numerator: u64,
        ratio_denominator: u64,
        budget_atoms: u64,
    },
}

/// Emission parameters of one network profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EmissionParams {
    pub name: &'static str,
    /// Combined target block time of all proof families.
    pub block_target_seconds: u64,
    /// Proof-of-work families. Each runs its own difficulty at `block_target_seconds *
    /// pow_families`, so each mines `1 / pow_families` of the blocks and its miners receive
    /// the 60% miner share of those blocks: 20% of the base emission per family with three.
    pub pow_families: u64,
    pub base: BaseSchedule,
    /// A restart of the geometric schedule at a fork; `None` on the dev rule.
    pub base_reset: Option<BaseReset>,
    /// Issued by the genesis block (height 0) to `launch_reserve`.
    pub genesis_premine_atoms: u64,
    pub launch_reserve: RecipientSlot,
    /// Total paid to each founder.
    pub founder_reward_atoms: u64,
    /// Heights `1..=founder_reward_blocks` pay the founders' reward.
    pub founder_reward_blocks: u64,
    pub founders: [RecipientSlot; 2],
    /// Heights `1..=development_reward_blocks` split the base subsidy 60/30/10. Later heights
    /// split it 60/40: the development share goes to the stakers. 0 keeps 60/30/10 for ever.
    pub development_reward_blocks: u64,
    /// Staking epoch length in blocks (24 h on main; the dev profile keeps 1440 blocks).
    pub staking_epoch_blocks: u64,
    /// Reward-origin maturity in blocks: a week on the dev and on main, a day on test. Staking
    /// claims are reward notes and mature with it.
    pub reward_maturity_blocks: u64,
    /// A bond created in epoch `c` first attests epoch `c + staking_activation_epochs`.
    pub staking_activation_epochs: u64,
    /// The evidence window: a bond exits no earlier than this many epochs after its last
    /// attested epoch. At most the reward maturity in epochs.
    pub staking_unlock_lag_epochs: u64,
    /// From this height the staking claim window is [`crate::LONG_CLAIM_WINDOW_EPOCHS`]
    /// epochs; `None` keeps the one-epoch window for ever.
    pub long_claim_window_from: Option<u64>,
    /// From this height a staking claim is weighted by the finality voting duty of the key the
    /// attestation names: `floor(D * B * voted / (W_elig * periods))` for the key periods of
    /// the epoch before in which that key cast a counted vote. `None`: every attestation claims
    /// the full share.
    pub duty_weighted_claims_from: Option<u64>,
}

const DEV: EmissionParams = EmissionParams {
    name: "dev",
    block_target_seconds: 60,
    pow_families: 3,
    base: BaseSchedule::PeriodTable {
        period_blocks: 21_900,
        table: &PERIOD_SUBSIDIES_ATOMIC,
        long_term_atoms: 50_000_000,
    },
    base_reset: None,
    genesis_premine_atoms: 0,
    launch_reserve: RecipientSlot::None,
    founder_reward_atoms: 0,
    founder_reward_blocks: 0,
    founders: [RecipientSlot::None, RecipientSlot::None],
    development_reward_blocks: 0,
    staking_epoch_blocks: 1440,
    reward_maturity_blocks: 10_080,
    staking_activation_epochs: 2,
    staking_unlock_lag_epochs: 7,
    long_claim_window_from: None,
    duty_weighted_claims_from: None,
};

/// Main's reward maturity and staking activation and unlock lag (blocks, epochs, epochs). The
/// `one-day` build runs main with test's: the test launch under the main identity.
#[cfg(not(feature = "one-day"))]
const MAIN_TIMING: (u64, u64, u64) = (20_160, 1, 7);
#[cfg(feature = "one-day")]
const MAIN_TIMING: (u64, u64, u64) = (2880, 1, 1);

/// Whether this build runs main with the one-day timing (feature `one-day`).
pub const ONE_DAY: bool = cfg!(feature = "one-day");

const MAIN: EmissionParams = EmissionParams {
    name: "main",
    block_target_seconds: 30,
    pow_families: 3,
    base: BaseSchedule::Geometric {
        initial_atoms: 1_337_671_661,
        interval_blocks: 87_600,
        ratio_numerator: 49,
        ratio_denominator: 50,
        budget_atoms: 5_859_000_000_000_000,
    },
    base_reset: Some(BaseReset {
        height: UPGRADE_HEIGHT,
        initial_atoms: 892_000_000,
        ratio_numerator: 74,
        ratio_denominator: 75,
    }),
    genesis_premine_atoms: 189_000_000_000_000,
    launch_reserve: RecipientSlot::Placeholder("main launch reserve (genesis.json)"),
    founder_reward_atoms: 126_000_000_000_000,
    founder_reward_blocks: 3_153_600,
    founders: [
        RecipientSlot::Placeholder("main founder 1 (genesis.json)"),
        RecipientSlot::Placeholder("main founder 2 (genesis.json)"),
    ],
    development_reward_blocks: 3_153_600,
    staking_epoch_blocks: 2880,
    reward_maturity_blocks: MAIN_TIMING.0,
    staking_activation_epochs: MAIN_TIMING.1,
    staking_unlock_lag_epochs: MAIN_TIMING.2,
    long_claim_window_from: Some(LONG_CLAIM_WINDOW_FROM),
    // Epoch 22: its claims pay for the votes of epoch 21, the first counted.
    duty_weighted_claims_from: Some(RULES_HEIGHT + 2880),
};

const TEST: EmissionParams = EmissionParams {
    name: "test",
    launch_reserve: RecipientSlot::Placeholder("test launch reserve (genesis.json)"),
    founders: [
        RecipientSlot::Placeholder("test founder 1 (genesis.json)"),
        RecipientSlot::Placeholder("test founder 2 (genesis.json)"),
    ],
    reward_maturity_blocks: 2880,
    staking_activation_epochs: 1,
    staking_unlock_lag_epochs: 1,
    ..MAIN
};

/// The dev profile, shared by every state that does not name a profile.
pub(crate) const DEV_PARAMS: &EmissionParams = &DEV;

/// The dev profile with the long staking claim window from epoch 10 (height 14,400): for dev
/// networks that rehearse the window.
const DEV_LONG_CLAIM_WINDOW: EmissionParams = EmissionParams { long_claim_window_from: Some(10 * DEV.staking_epoch_blocks), ..DEV };

/// The dev profile with the long claim window from epoch 10 and duty-weighted claims from
/// epoch 22 (height 31,680): for dev networks that rehearse the 2027 upgrade.
const DEV_UPGRADE_REHEARSAL: EmissionParams = EmissionParams { duty_weighted_claims_from: Some(22 * DEV.staking_epoch_blocks), ..DEV_LONG_CLAIM_WINDOW };

/// The dev profile with the long claim window from the first epoch: the widest window of any
/// profile.
const DEV_WIDEST_CLAIM_WINDOW: EmissionParams = EmissionParams { long_claim_window_from: Some(0), ..DEV };

impl EmissionParams {
    /// The profile a codec reads staking counters under before it knows the chain's own: no
    /// profile keeps an epoch open longer.
    pub const fn widest_claim_window() -> &'static Self {
        &DEV_WIDEST_CLAIM_WINDOW
    }

    /// Dev networks without a `profile` (also the default of `EpochSupplyState::genesis`).
    pub const fn dev() -> &'static Self {
        &DEV
    }

    /// The dev profile with the long claim window from epoch 10.
    pub const fn dev_long_claim_window() -> &'static Self {
        &DEV_LONG_CLAIM_WINDOW
    }

    /// The dev profile with the long claim window and duty-weighted claims (from epoch 22).
    pub const fn dev_upgrade_rehearsal() -> &'static Self {
        &DEV_UPGRADE_REHEARSAL
    }

    /// The first staking epoch whose claims are weighted by voting duty, if any.
    pub const fn duty_weighted_from_epoch(&self) -> Option<u64> {
        match self.duty_weighted_claims_from {
            Some(h) => Some(h / self.staking_epoch_blocks),
            None => None,
        }
    }

    /// Whether claims for staking epoch `epoch` are weighted by voting duty.
    pub const fn duty_weighted(&self, epoch: u64) -> bool {
        match self.duty_weighted_from_epoch() {
            Some(e) => epoch >= e,
            None => false,
        }
    }

    /// Mainnet emission v2.
    pub const fn main() -> &'static Self {
        &MAIN
    }

    /// The test network: `main()` with rewards maturing in a day and one-epoch staking
    /// activation and unbond lag.
    pub const fn test() -> &'static Self {
        &TEST
    }

    /// Whether this profile issues anything beyond the dev rule (premine or founders' reward):
    /// such a profile needs the emission v2 reward policy and genesis.
    pub const fn is_v2(&self) -> bool {
        self.genesis_premine_atoms > 0 || self.founder_reward_atoms > 0
    }

    pub const fn blocks_per_day(&self) -> u64 {
        86_400 / self.block_target_seconds
    }

    /// Per-family target block time (each family's difficulty adjustment aims at this).
    pub const fn family_block_target_seconds(&self) -> u64 {
        self.block_target_seconds * self.pow_families
    }

    /// The staking epoch of a height under this profile. Genesis is in epoch 0.
    pub const fn staking_epoch(&self, height: u64) -> u64 {
        height / self.staking_epoch_blocks
    }

    /// The premine issued by the block at `height` (only genesis has one).
    pub const fn genesis_premine(&self, height: u64) -> Amount {
        Amount::from_atomic(if height == 0 {
            self.genesis_premine_atoms
        } else {
            0
        })
    }

    /// What each founder receives in the block at `height`.
    pub const fn founder_reward(&self, height: u64) -> Amount {
        let blocks = self.founder_reward_blocks;
        if height == 0 || height > blocks {
            return Amount::ZERO;
        }
        let base = self.founder_reward_atoms / blocks;
        let extra = self.founder_reward_atoms % blocks;
        Amount::from_atomic(base + if height <= extra { 1 } else { 0 })
    }

    /// Founders' reward paid to each founder through `height` (inclusive).
    pub const fn founder_reward_through(&self, height: u64) -> Amount {
        let blocks = self.founder_reward_blocks;
        if blocks == 0 {
            return Amount::ZERO;
        }
        let paid = if height < blocks { height } else { blocks };
        let extra = self.founder_reward_atoms % blocks;
        let extra_paid = if paid < extra { paid } else { extra };
        Amount::from_atomic(paid * (self.founder_reward_atoms / blocks) + extra_paid)
    }

    /// The base block subsidy at `height`, before the cap clip and the 60/30/10 split.
    pub fn base_subsidy(&self, height: u64) -> Amount {
        let Some(index) = height.checked_sub(1) else {
            return Amount::ZERO;
        };
        match self.base {
            BaseSchedule::PeriodTable {
                period_blocks,
                table,
                long_term_atoms,
            } => {
                let period = index / period_blocks;
                Amount::from_atomic(match usize::try_from(period) {
                    Ok(p) if p < table.len() => table[p],
                    _ => long_term_atoms,
                })
            }
            BaseSchedule::Geometric { budget_atoms, .. } => {
                let (subsidy, before) = self.geometric_position(index);
                let left = u128::from(budget_atoms).saturating_sub(before);
                Amount::from_atomic(u128::from(subsidy).min(left) as u64)
            }
        }
    }

    /// The scheduled base issuance through `height` (inclusive).
    pub fn base_issued_through(&self, height: u64) -> Amount {
        match self.base {
            BaseSchedule::PeriodTable {
                period_blocks,
                table,
                long_term_atoms,
            } => {
                let mut total = 0u128;
                let mut paid = 0u64;
                for subsidy in table {
                    let n = height.saturating_sub(paid).min(period_blocks);
                    total += u128::from(n) * u128::from(*subsidy);
                    paid += n;
                }
                total += u128::from(height - paid) * u128::from(long_term_atoms);
                Amount::from_atomic(total.min(u128::from(u64::MAX)) as u64)
            }
            BaseSchedule::Geometric { budget_atoms, .. } => {
                if height == 0 {
                    return Amount::ZERO;
                }
                let (subsidy, before) = self.geometric_position(height - 1);
                let through = before + u128::from(subsidy);
                Amount::from_atomic(through.min(u128::from(budget_atoms)) as u64)
            }
        }
    }

    /// Everything scheduled through `height` (inclusive): premine, founders and base.
    /// Unclaimed staking budget is never issued, so a chain's issued counter can be lower.
    pub fn scheduled_issuance_through(&self, height: u64) -> ScheduledIssuance {
        let founder = self.founder_reward_through(height);
        ScheduledIssuance {
            premine: Amount::from_atomic(self.genesis_premine_atoms),
            founders: [founder, founder],
            base: self.base_issued_through(height),
        }
    }

    /// The last height that issues anything, or `None` if emission never ends (dev tail).
    pub fn emission_end_height(&self) -> Option<u64> {
        let BaseSchedule::Geometric {
            initial_atoms,
            interval_blocks,
            ratio_numerator,
            ratio_denominator,
            budget_atoms,
        } = self.base
        else {
            return None;
        };
        let budget = u128::from(budget_atoms);
        let base_end = match self.base_reset {
            Some(r) => {
                let first = r.height - 1;
                let (_, before) = series_position(initial_atoms, interval_blocks, ratio_numerator, ratio_denominator, budget, 0, first);
                if before >= budget {
                    series_end(initial_atoms, interval_blocks, ratio_numerator, ratio_denominator, budget, 0)
                } else {
                    first + series_end(r.initial_atoms, interval_blocks, r.ratio_numerator, r.ratio_denominator, budget, before)
                }
            }
            None => series_end(initial_atoms, interval_blocks, ratio_numerator, ratio_denominator, budget, 0),
        };
        Some(base_end.max(if self.founder_reward_atoms > 0 {
            self.founder_reward_blocks
        } else {
            0
        }))
    }

    /// The split of the base subsidy `base` of the block at `height`: 60/30/10 while the
    /// development share runs, then 60/40.
    pub fn allocation(&self, height: u64, base: Amount) -> Allocation {
        if self.development_reward_blocks > 0 && height > self.development_reward_blocks {
            late_allocation(base)
        } else {
            planned_allocation(base)
        }
    }

    /// The full scheduled reward of the block at `height`: premine, founders and the 60/30/10
    /// split of the base subsidy. Equals `EpochSupplyState::block_budget` far from the cap.
    pub fn block_reward(&self, height: u64) -> BlockReward {
        let base = self.base_subsidy(height);
        BlockReward {
            premine: self.genesis_premine(height),
            founders: [self.founder_reward(height); 2],
            base,
            allocation: self.allocation(height, base),
        }
    }

    /// (subsidy of the period of `index`, scheduled base issuance before `index`), unclipped
    /// except that a period starting past the budget has subsidy 0. With a reset, the series
    /// in force at `index` is walked with everything scheduled before it.
    fn geometric_position(&self, index: u64) -> (u64, u128) {
        let BaseSchedule::Geometric {
            initial_atoms,
            interval_blocks,
            ratio_numerator,
            ratio_denominator,
            budget_atoms,
        } = self.base
        else {
            unreachable!("geometric schedule only")
        };
        let budget = u128::from(budget_atoms);
        if let Some(r) = self.base_reset {
            let first = r.height - 1;
            if index >= first {
                let (_, before) = series_position(initial_atoms, interval_blocks, ratio_numerator, ratio_denominator, budget, 0, first);
                return series_position(r.initial_atoms, interval_blocks, r.ratio_numerator, r.ratio_denominator, budget, before, index - first);
            }
        }
        series_position(initial_atoms, interval_blocks, ratio_numerator, ratio_denominator, budget, 0, index)
    }
}

/// (subsidy at `index` into a geometric series, scheduled issuance before it), with `before`
/// already scheduled ahead of the series; subsidy 0 once the budget is spent.
fn series_position(initial: u64, interval: u64, num: u64, den: u64, budget: u128, mut before: u128, index: u64) -> (u64, u128) {
    let period = index / interval;
    let offset = index % interval;
    let mut subsidy = u128::from(initial);
    let mut k = 0;
    // Ends after at most a few hundred periods on main: the subsidy reaches 0 or the budget
    // is spent.
    while k < period {
        if subsidy == 0 || before >= budget {
            return (0, before);
        }
        before += u128::from(interval) * subsidy;
        subsidy = subsidy * u128::from(num) / u128::from(den);
        k += 1;
    }
    (subsidy as u64, before + u128::from(offset) * subsidy)
}

/// Indexes a geometric series pays until its budget is spent, with `issued` already scheduled
/// ahead of it.
fn series_end(initial: u64, interval: u64, num: u64, den: u64, budget: u128, mut issued: u128) -> u64 {
    let (mut subsidy, mut period) = (u128::from(initial), 0u64);
    loop {
        if subsidy == 0 {
            break period * interval;
        }
        let full = u128::from(interval) * subsidy;
        if issued + full >= budget {
            break period * interval + (budget - issued).div_ceil(subsidy) as u64;
        }
        issued += full;
        subsidy = subsidy * u128::from(num) / u128::from(den);
        period += 1;
    }
}

/// Scheduled issuance totals through some height.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScheduledIssuance {
    pub premine: Amount,
    pub founders: [Amount; 2],
    pub base: Amount,
}

impl ScheduledIssuance {
    pub const fn total(self) -> Amount {
        Amount::from_atomic(
            self.premine.atomic()
                + self.founders[0].atomic()
                + self.founders[1].atomic()
                + self.base.atomic(),
        )
    }
}

/// The scheduled reward of one block (no cap clip).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockReward {
    pub premine: Amount,
    /// Each founder's output.
    pub founders: [Amount; 2],
    /// The base subsidy, split by `allocation`.
    pub base: Amount,
    pub allocation: Allocation,
}

impl BlockReward {
    pub const fn total(self) -> Amount {
        Amount::from_atomic(
            self.premine.atomic()
                + self.founders[0].atomic()
                + self.founders[1].atomic()
                + self.base.atomic(),
        )
    }
}

// Every profile's scheduled total fits under the cap (checked in tests for the geometric ones).
const _: () = assert!(
    MAIN.genesis_premine_atoms + 2 * MAIN.founder_reward_atoms + 5_859_000_000_000_000
        == ISSUANCE_CAP_ATOMIC
);

// The long claim window fits in the unlock lag, except with the one-epoch lag of test and the
// one-day build.
const _: () = assert!(
    ONE_DAY || crate::LONG_CLAIM_WINDOW_EPOCHS <= MAIN.staking_unlock_lag_epochs
);

// The unlock lag fits in the reward maturity on every profile.
const _: () = {
    let profiles = [&DEV, &MAIN, &TEST];
    let mut i = 0;
    while i < profiles.len() {
        let p = profiles[i];
        assert!(p.staking_activation_epochs >= 1 && p.staking_unlock_lag_epochs >= 1);
        assert!(p.staking_unlock_lag_epochs * p.staking_epoch_blocks <= p.reward_maturity_blocks);
        i += 1;
    }
};
