//! Integer monetary accounting for z0.
//!
//! All amounts are in atomic units; one Z0 is 100,000,000 atoms. Subsidies are split 60/30/10
//! between miner, staking and development, and every rounding remainder goes to the miner.
//! Unearned staking is never issued.
//!
//! [`SupplyState`] and [`EpochSupplyState`] only do the accounting: callers must establish
//! block order, branch membership, replay protection and staking evidence. In the epoch model
//! coinbases issue the miner and development shares, each block's staking share accumulates
//! into an epoch budget `B_e`, claims for a closed epoch are capped at `B_e`, and the rest is
//! discarded when the claim window ends.
//!
//! [`EmissionParams`] holds the schedule per network profile: `dev()` for dev networks,
//! `main()` and `test()` for mainnet emission v2 (see `docs/issuance.md`).

#![forbid(unsafe_code)]

mod accounting;
mod amount;
mod emission;
mod params;
mod reward_height;
mod staking;
mod table;

pub use accounting::{AccountingError, BlockBudget, BlockIssuance, SupplyState};
pub use amount::{Amount, AmountError};
pub use emission::{
    late_allocation, planned_allocation, reward_block_index, scheduled_subsidy, Allocation, ATOMIC_DECIMALS,
    ATOMIC_UNITS_PER_Z0, BLOCKS_PER_SUBSIDY_PERIOD, BLOCK_TARGET_SECONDS, FIRST_LONG_TERM_HEIGHT,
    ISSUANCE_CAP, ISSUANCE_CAP_ATOMIC, LONG_TERM_SUBSIDY, SUBSIDY_PERIODS, TICKER,
};
pub use params::{BaseReset, BaseSchedule, BlockReward, EmissionParams, RecipientSlot, ScheduledIssuance, LONG_CLAIM_WINDOW_FROM, ONE_DAY, RULES_HEIGHT, UPGRADE_HEIGHT};
pub use reward_height::{unverified_reward_blocks_remaining, unverified_reward_blocks_remaining_with, RewardHeightError};
pub use staking::{
    staking_epoch, EpochBlockIssuance, EpochStakingBudget, EpochSupplyState, StakingClaim,
    StakingError, LONG_CLAIM_WINDOW_EPOCHS, STAKING_CLAIM_WINDOW_EPOCHS, STAKING_EPOCH_BLOCKS,
};
pub use table::{PERIOD_SUBSIDIES_ATOMIC, SUBSIDY_TABLE_SHA256};
