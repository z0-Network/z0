//! Epoch-level staking accounting.
//!
//! Private stakers cannot be paid inside a coinbase, so the per-block staking budget
//! is lifted to the epoch level:
//!
//! 1. Every block still splits its capped subsidy 60/30/10. The miner and development
//!    shares are issued immediately. The coinbase issues no staking; the block's
//!    staking budget `floor(3c/10)` is added to the epoch counter
//!    `B_e = sum_{h in e} staking_budget(h)`. Nothing is issued and no note exists for it.
//! 2. Once epoch `e` is closed (the chain has a block in a later epoch), private claims
//!    for `e` may be issued until the end of epoch `e + K`, where `K` is the epoch's claim
//!    window: `STAKING_CLAIM_WINDOW_EPOCHS` (one) until the profile's
//!    `long_claim_window_from`, `LONG_CLAIM_WINDOW_EPOCHS` (seven) from there. The claims
//!    of `e` sum to at most `B_e`.
//! 3. When the first block of epoch `e + K + 1` is issued, `B_e - sum claims(e)` is
//!    discarded. It is never issued, redirected or pooled.
//!
//! Cap rule: reservation. Open budgets (`B_e - sum claims(e)` for every epoch whose
//! window is still open) are reserved against [`ISSUANCE_CAP`]. A block's subsidy is
//! clipped to `ISSUANCE_CAP - issued - reserved`, so `issued + reserved <= ISSUANCE_CAP`
//! holds after every step and a valid claim can never cross the cap, even if every claim
//! arrives. A claim moves atoms from reserved to issued. Expiry releases the reservation;
//! the released capacity is not issued to anyone, it only stops clipping later blocks'
//! own scheduled subsidies, exactly like unearned staking in the per-block model.
//!
//! Like [`SupplyState`], this type is accounting only. The caller must establish height
//! ordering within the active branch, staking eligibility and duty evidence, replay
//! prevention (vote nullifiers), and bind every credit to its ledger output.

use core::fmt;

use crate::params::DEV_PARAMS;
use crate::{
    AccountingError, Amount, AmountError, BlockBudget, EmissionParams, SupplyState, ISSUANCE_CAP,
};

/// Dev epoch length in blocks. Main and test take theirs from the profile (2880, 24 h at 30 s).
pub const STAKING_EPOCH_BLOCKS: u64 = 1440;

/// The opening claim window K: claims for epoch `e` are accepted in blocks of epochs
/// `e+1 ..= e+K`.
pub const STAKING_CLAIM_WINDOW_EPOCHS: u64 = 1;

/// The claim window from the profile's `long_claim_window_from`: a week of daily epochs, so a
/// wallet that opens once a week still collects every epoch.
///
/// On main neither window exceeds `U = 7` (the unlock and evidence lag): the bond is locked
/// through `attestation epoch + U`, so it still exists for every claim, and a claim at the end
/// of the window matures while equivocation evidence against it can still land. Test and the
/// `one-day` build have the same window with `U = 1`: there a claim may be paid after the bond
/// could exit and after the evidence window.
pub const LONG_CLAIM_WINDOW_EPOCHS: u64 = 7;

const CLOSED: usize = LONG_CLAIM_WINDOW_EPOCHS as usize;
// On dev the windows do not exceed the unlock/evidence lag U = 7 epochs (= REWARD_MATURITY_BLOCKS);
// `params` checks main.
const _: () = assert!(
    STAKING_CLAIM_WINDOW_EPOCHS >= 1
        && STAKING_CLAIM_WINDOW_EPOCHS <= LONG_CLAIM_WINDOW_EPOCHS
        && LONG_CLAIM_WINDOW_EPOCHS * STAKING_EPOCH_BLOCKS <= crate::reward_height::REWARD_MATURITY_BLOCKS
);

/// The staking epoch of a block height. Genesis (height 0) is in epoch 0.
pub const fn staking_epoch(height: u64) -> u64 {
    height / STAKING_EPOCH_BLOCKS
}

/// The budget counter of one open epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EpochStakingBudget {
    epoch: u64,
    budget: Amount,
    claimed: Amount,
}

impl EpochStakingBudget {
    pub fn new(epoch: u64, budget: Amount, claimed: Amount) -> Result<Self, StakingError> {
        if claimed > budget {
            return Err(StakingError::ClaimExceedsBudget {
                epoch,
                requested: claimed,
                remaining: budget,
            });
        }
        Ok(Self {
            epoch,
            budget,
            claimed,
        })
    }

    pub const fn epoch(self) -> u64 {
        self.epoch
    }

    /// `B_e`: the summed staking budgets of the epoch's issued blocks so far.
    pub const fn budget(self) -> Amount {
        self.budget
    }

    pub const fn claimed(self) -> Amount {
        self.claimed
    }

    /// `B_e - sum claims(e)`: still claimable (if the window is open) and reserved.
    pub const fn unclaimed(self) -> Amount {
        // Construction and every mutation preserve claimed <= budget.
        Amount::from_atomic(self.budget.atomic() - self.claimed.atomic())
    }
}

/// Supply totals plus the per-epoch staking counters of the open claim windows.
///
/// Invariants: `burned <= issued`, `claimed(e) <= B_e` for every open epoch, the
/// current epoch has no claims, and `issued + reserved <= ISSUANCE_CAP`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EpochSupplyState {
    supply: SupplyState,
    /// Epoch of the most recently issued block (or the restored position).
    current_epoch: u64,
    /// `B` of the current epoch, which cannot be claimed yet.
    current_budget: Amount,
    /// `closed[j]` is the counter of epoch `current_epoch - 1 - j`. Entries for epochs
    /// below zero or past their window do not exist; they stay zero and can never be
    /// addressed.
    closed: [(Amount, Amount); CLOSED],
    /// The emission profile: subsidy schedule, founders' reward, premine and epoch length.
    /// [`Self::genesis`] and [`Self::new`] use the dev profile.
    params: &'static EmissionParams,
}

impl EpochSupplyState {
    /// The dev profile before any block (unchanged behaviour).
    pub const fn genesis() -> Self {
        Self::genesis_for(DEV_PARAMS)
    }

    /// The state before the genesis block under `params`. Issue the genesis block (height 0)
    /// with [`Self::issue_block`] to issue the profile's premine.
    pub const fn genesis_for(params: &'static EmissionParams) -> Self {
        Self {
            supply: SupplyState::genesis(),
            current_epoch: 0,
            current_budget: Amount::ZERO,
            closed: [(Amount::ZERO, Amount::ZERO); CLOSED],
            params,
        }
    }

    /// The emission profile of this state.
    pub const fn params(self) -> &'static EmissionParams {
        self.params
    }

    /// As [`Self::new`] under the emission profile `params`.
    pub fn new_for(
        params: &'static EmissionParams,
        cumulative_issued: Amount,
        cumulative_burned: Amount,
        current_epoch: u64,
        open: &[EpochStakingBudget],
    ) -> Result<Self, StakingError> {
        Self::restore(params, cumulative_issued, cumulative_burned, current_epoch, open)
    }

    /// The claim window of `epoch`: how many epochs after it a claim for it is accepted.
    /// Epochs whose opening window is still open at the profile's `long_claim_window_from`
    /// get the long window.
    pub fn claim_window(self, epoch: u64) -> u64 {
        self.window(epoch)
    }

    /// The last epoch whose blocks may still carry claims for `epoch`, or `None` if it
    /// would not fit in `u64` (such an epoch never closes).
    pub fn last_claim_epoch(self, epoch: u64) -> Option<u64> {
        epoch.checked_add(self.window(epoch))
    }

    fn window(self, epoch: u64) -> u64 {
        match self.params.long_claim_window_from {
            Some(from) if epoch.saturating_add(STAKING_CLAIM_WINDOW_EPOCHS) >= self.params.staking_epoch(from) => LONG_CLAIM_WINDOW_EPOCHS,
            _ => STAKING_CLAIM_WINDOW_EPOCHS,
        }
    }

    /// Restore from authenticated totals.
    ///
    /// `open` lists the counters of the current epoch and of the closed epochs whose
    /// window is still open (`current_epoch - K ..= current_epoch`, K each epoch's own
    /// window). Omitted epochs count as zero; duplicates, epochs outside their window and
    /// claims against the current epoch are refused. Like [`SupplyState::new`], this checks
    /// the monetary invariants, not the history that produced them.
    pub fn new(
        cumulative_issued: Amount,
        cumulative_burned: Amount,
        current_epoch: u64,
        open: &[EpochStakingBudget],
    ) -> Result<Self, StakingError> {
        Self::restore(DEV_PARAMS, cumulative_issued, cumulative_burned, current_epoch, open)
    }

    fn restore(
        params: &'static EmissionParams,
        cumulative_issued: Amount,
        cumulative_burned: Amount,
        current_epoch: u64,
        open: &[EpochStakingBudget],
    ) -> Result<Self, StakingError> {
        let supply = SupplyState::new(cumulative_issued, cumulative_burned)?;
        let mut state = Self {
            supply,
            current_epoch,
            current_budget: Amount::ZERO,
            closed: [(Amount::ZERO, Amount::ZERO); CLOSED],
            params,
        };
        let mut seen = [false; CLOSED + 1];
        for record in open {
            let age = current_epoch
                .checked_sub(record.epoch)
                .filter(|age| *age <= state.window(record.epoch))
                .ok_or(StakingError::EpochOutsideWindow {
                    epoch: record.epoch,
                    current: current_epoch,
                })?;
            if seen[age as usize] {
                return Err(StakingError::DuplicateEpoch {
                    epoch: record.epoch,
                });
            }
            seen[age as usize] = true;
            if age == 0 {
                if record.claimed != Amount::ZERO {
                    return Err(StakingError::EpochNotClosed {
                        epoch: record.epoch,
                        current: current_epoch,
                    });
                }
                state.current_budget = record.budget;
            } else {
                state.closed[age as usize - 1] = (record.budget, record.claimed);
            }
        }
        let reserved = state.reserved_staking_checked()?;
        if cumulative_issued.checked_add(reserved)? > ISSUANCE_CAP {
            return Err(StakingError::ReservedAboveCap {
                issued: cumulative_issued,
                reserved,
            });
        }
        Ok(state)
    }

    pub const fn supply(self) -> SupplyState {
        self.supply
    }

    pub const fn cumulative_issued(self) -> Amount {
        self.supply.cumulative_issued()
    }

    pub const fn cumulative_burned(self) -> Amount {
        self.supply.cumulative_burned()
    }

    pub const fn outstanding(self) -> Amount {
        self.supply.outstanding()
    }

    /// Circulating supply: issued minus burned (the same as [`Self::outstanding`]).
    pub const fn circulating(self) -> Amount {
        self.supply.outstanding()
    }

    /// `ISSUANCE_CAP - issued`. Includes the reserved open budgets.
    pub const fn remaining_issuance(self) -> Amount {
        self.supply.remaining_issuance()
    }

    pub const fn current_epoch(self) -> u64 {
        self.current_epoch
    }

    /// sum unclaimed budget over every epoch whose window is open (including the current one).
    pub fn reserved_staking(self) -> Amount {
        // Invariant issued + reserved <= ISSUANCE_CAP rules out overflow.
        self.reserved_staking_checked()
            .expect("reserved staking is bounded by the issuance cap")
    }

    /// `ISSUANCE_CAP - issued - reserved`: what new blocks may still issue or reserve.
    pub fn unreserved_capacity(self) -> Amount {
        Amount::from_atomic(self.remaining_issuance().atomic() - self.reserved_staking().atomic())
    }

    /// The counter of `epoch` if its window is open (or it is the current epoch).
    pub fn epoch_budget(self, epoch: u64) -> Option<EpochStakingBudget> {
        let age = self
            .current_epoch
            .checked_sub(epoch)
            .filter(|age| *age <= self.window(epoch))?;
        Some(if age == 0 {
            EpochStakingBudget {
                epoch,
                budget: self.current_budget,
                claimed: Amount::ZERO,
            }
        } else {
            let (budget, claimed) = self.closed[age as usize - 1];
            EpochStakingBudget {
                epoch,
                budget,
                claimed,
            }
        })
    }

    /// Every existing epoch counter in the window, ascending. Persist these (with the
    /// supply totals and the current epoch) to restore through [`Self::new`].
    pub fn open_epochs(self) -> impl Iterator<Item = EpochStakingBudget> {
        let first = self.current_epoch.saturating_sub(LONG_CLAIM_WINDOW_EPOCHS);
        (first..=self.current_epoch).filter_map(move |epoch| self.epoch_budget(epoch))
    }

    /// What a claim for `epoch` may still issue now (zero if not claimable).
    pub fn claimable(self, epoch: u64) -> Amount {
        match self.epoch_budget(epoch) {
            Some(record) if epoch < self.current_epoch => record.unclaimed(),
            _ => Amount::ZERO,
        }
    }

    /// Quote the budget of a block at `height` given the current reservations
    /// (after the expiry that block would cause).
    pub fn block_budget(self, height: u64) -> Result<BlockBudget, StakingError> {
        let (rolled, _) = self.rolled_to(self.params.staking_epoch(height))?;
        Ok(BlockBudget::clipped_with(
            self.params,
            height,
            rolled.unreserved_capacity(),
        ))
    }

    /// Issue one block in the epoch model.
    ///
    /// `coinbase_staking` must be zero: the coinbase never pays staking. Entering a later epoch
    /// first discards every budget whose window has ended. The subsidy is then clipped to the
    /// unreserved capacity, the miner and development shares are issued and the staking share is
    /// added to `B_e`. Under emission v2 the block also issues the founders' outputs and, at
    /// genesis, the premine. Errors leave the state unchanged.
    pub fn issue_block(
        &mut self,
        height: u64,
        coinbase_staking: Amount,
    ) -> Result<EpochBlockIssuance, StakingError> {
        if coinbase_staking != Amount::ZERO {
            return Err(StakingError::CoinbaseStakingRefused {
                amount: coinbase_staking,
            });
        }
        let epoch = self.params.staking_epoch(height);
        let (mut next, expired_staking) = self.rolled_to(epoch)?;
        let budget = BlockBudget::clipped_with(self.params, height, next.unreserved_capacity());
        let actual_issued = budget.coinbase_issued();
        next.supply = SupplyState::new(
            next.supply.cumulative_issued().checked_add(actual_issued)?,
            next.supply.cumulative_burned(),
        )?;
        next.current_budget = next.current_budget.checked_add(budget.staking_budget())?;
        debug_assert!(next.check_cap().is_ok());
        *self = next;
        Ok(EpochBlockIssuance {
            budget,
            epoch,
            expired_staking,
            actual_issued,
        })
    }

    /// Issue one private staking claim for a closed epoch whose window is open.
    ///
    /// The window is judged against the epoch of the most recently issued block, so the
    /// caller applies a block's coinbase ([`Self::issue_block`]) before its claims.
    /// Requires `0 < amount <= B_e - sum claims(e)`. The amount was reserved, so it can
    /// never cross the cap. Errors leave the state unchanged.
    pub fn issue_staking_claim(
        &mut self,
        epoch: u64,
        amount: Amount,
    ) -> Result<StakingClaim, StakingError> {
        let current = self.current_epoch;
        if epoch >= current {
            return Err(StakingError::EpochNotClosed { epoch, current });
        }
        if current - epoch > self.window(epoch) {
            return Err(StakingError::ClaimWindowClosed { epoch, current });
        }
        if amount == Amount::ZERO {
            return Err(StakingError::ZeroClaim);
        }
        let index = (current - epoch - 1) as usize;
        let (budget, claimed) = self.closed[index];
        let remaining = budget.checked_sub(claimed)?;
        if amount > remaining {
            return Err(StakingError::ClaimExceedsBudget {
                epoch,
                requested: amount,
                remaining,
            });
        }
        let mut next = *self;
        next.supply = SupplyState::new(
            self.supply.cumulative_issued().checked_add(amount)?,
            self.supply.cumulative_burned(),
        )?;
        next.closed[index].1 = claimed.checked_add(amount)?;
        next.check_cap()?;
        *self = next;
        Ok(StakingClaim {
            epoch,
            amount,
            remaining: remaining.checked_sub(amount)?,
        })
    }

    /// Burn outstanding supply. Never restores issuance capacity or staking budget.
    pub fn burn(&mut self, amount: Amount) -> Result<(), StakingError> {
        Ok(self.supply.burn(amount)?)
    }

    fn reserved_staking_checked(self) -> Result<Amount, AmountError> {
        let mut total = self.current_budget;
        for (budget, claimed) in self.closed {
            total = total.checked_add(budget.checked_sub(claimed)?)?;
        }
        Ok(total)
    }

    fn check_cap(self) -> Result<(), StakingError> {
        let reserved = self.reserved_staking_checked()?;
        if self.cumulative_issued().checked_add(reserved)? > ISSUANCE_CAP {
            return Err(StakingError::ReservedAboveCap {
                issued: self.cumulative_issued(),
                reserved,
            });
        }
        Ok(())
    }

    /// Advance to `epoch`, discarding the unclaimed budget of every epoch that leaves
    /// the window. Returns the new state and the discarded (never issued) amount.
    fn rolled_to(self, epoch: u64) -> Result<(Self, Amount), StakingError> {
        let current = self.current_epoch;
        if epoch < current {
            return Err(StakingError::EpochRegression {
                current,
                requested: epoch,
            });
        }
        if epoch == current {
            return Ok((self, Amount::ZERO));
        }
        let shift = epoch - current;
        // Old window, by age before the shift: age 0 = current, age a = closed[a-1].
        let old = |age: u64| -> (Amount, Amount) {
            if age == 0 {
                (self.current_budget, Amount::ZERO)
            } else {
                self.closed[age as usize - 1]
            }
        };
        let mut next = self;
        next.current_epoch = epoch;
        next.current_budget = Amount::ZERO;
        // Slots that receive nothing are epochs in which no block was issued.
        next.closed = [(Amount::ZERO, Amount::ZERO); CLOSED];
        let mut expired = Amount::ZERO;
        for age in 0..=LONG_CLAIM_WINDOW_EPOCHS {
            let (budget, claimed) = old(age);
            let new_age = shift.saturating_add(age); // >= 1 because shift >= 1
            if new_age <= self.window(current.saturating_sub(age)) {
                next.closed[new_age as usize - 1] = (budget, claimed);
            } else {
                expired = expired.checked_add(budget.checked_sub(claimed)?)?;
            }
        }
        Ok((next, expired))
    }
}

/// The result of one epoch-model block issuance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EpochBlockIssuance {
    budget: BlockBudget,
    epoch: u64,
    expired_staking: Amount,
    actual_issued: Amount,
}

impl EpochBlockIssuance {
    pub const fn budget(self) -> BlockBudget {
        self.budget
    }

    pub const fn epoch(self) -> u64 {
        self.epoch
    }

    pub const fn miner(self) -> Amount {
        self.budget.miner()
    }

    pub const fn development_maintenance(self) -> Amount {
        self.budget.development_maintenance()
    }

    /// Added to `B_epoch` (reserved, not issued).
    pub const fn staking_budget(self) -> Amount {
        self.budget.staking_budget()
    }

    /// Unclaimed budget of epochs whose window closed with this block. Never issued.
    pub const fn expired_staking(self) -> Amount {
        self.expired_staking
    }

    /// Each founder's output (emission v2; zero on the dev profile).
    pub const fn founders(self) -> [Amount; 2] {
        self.budget.founders()
    }

    /// The premine (emission v2, genesis only; zero on the dev profile).
    pub const fn premine(self) -> Amount {
        self.budget.premine()
    }

    /// What this block's coinbase issues: miner plus development, plus the founders' outputs
    /// and the premine under emission v2.
    pub const fn actual_issued(self) -> Amount {
        self.actual_issued
    }
}

/// The result of one accepted staking claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StakingClaim {
    epoch: u64,
    amount: Amount,
    remaining: Amount,
}

impl StakingClaim {
    pub const fn epoch(self) -> u64 {
        self.epoch
    }

    /// Issued by this claim.
    pub const fn amount(self) -> Amount {
        self.amount
    }

    /// Still claimable for the epoch afterwards.
    pub const fn remaining(self) -> Amount {
        self.remaining
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StakingError {
    /// The epoch model never pays staking in the coinbase.
    CoinbaseStakingRefused {
        amount: Amount,
    },
    /// A block or quote for an epoch before the current one.
    EpochRegression {
        current: u64,
        requested: u64,
    },
    /// Claims for the current or a future epoch (its `B_e` is not final).
    EpochNotClosed {
        epoch: u64,
        current: u64,
    },
    /// The claim window of `epoch` ended; its unclaimed budget is discarded.
    ClaimWindowClosed {
        epoch: u64,
        current: u64,
    },
    ClaimExceedsBudget {
        epoch: u64,
        requested: Amount,
        remaining: Amount,
    },
    ZeroClaim,
    /// Restored counters outside their window (`current - K ..= current`).
    EpochOutsideWindow {
        epoch: u64,
        current: u64,
    },
    DuplicateEpoch {
        epoch: u64,
    },
    /// `issued + reserved` would exceed the issuance cap.
    ReservedAboveCap {
        issued: Amount,
        reserved: Amount,
    },
    Accounting(AccountingError),
}

impl From<AccountingError> for StakingError {
    fn from(error: AccountingError) -> Self {
        Self::Accounting(error)
    }
}

impl From<AmountError> for StakingError {
    fn from(error: AmountError) -> Self {
        Self::Accounting(AccountingError::Amount(error))
    }
}

impl fmt::Display for StakingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CoinbaseStakingRefused { amount } => {
                write!(f, "coinbase staking {amount} is refused in the epoch model")
            }
            Self::EpochRegression { current, requested } => {
                write!(f, "epoch {requested} precedes the current epoch {current}")
            }
            Self::EpochNotClosed { epoch, current } => {
                write!(f, "epoch {epoch} is not closed (current epoch {current})")
            }
            Self::ClaimWindowClosed { epoch, current } => write!(
                f,
                "claim window of epoch {epoch} is closed (current epoch {current})"
            ),
            Self::ClaimExceedsBudget {
                epoch,
                requested,
                remaining,
            } => write!(
                f,
                "staking claim {requested} exceeds the remaining budget {remaining} of epoch {epoch}"
            ),
            Self::ZeroClaim => write!(f, "a staking claim must be positive"),
            Self::EpochOutsideWindow { epoch, current } => write!(
                f,
                "epoch {epoch} is outside the open window of current epoch {current}"
            ),
            Self::DuplicateEpoch { epoch } => write!(f, "epoch {epoch} is listed twice"),
            Self::ReservedAboveCap { issued, reserved } => write!(
                f,
                "issued {issued} plus reserved staking {reserved} exceeds the issuance cap"
            ),
            Self::Accounting(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for StakingError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Accounting(error) => Some(error),
            _ => None,
        }
    }
}
