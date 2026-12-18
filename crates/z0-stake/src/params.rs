//! Staking parameters of the relation (`docs/issuance.md` "Staking"). The epoch length and the
//! maturity of a network come from its chain parameters: these constants are the dev defaults.

use z0_core::{Amount, ATOMIC_DECIMALS};
use z0_relation::{RECIPIENT_NOTE_VERSION, TAGGED_NOTE_VERSION};

use crate::hash_fields;

/// Dev default: one epoch is 1440 blocks. Epoch `e` covers heights `[e*L, (e+1)*L)`.
pub const EPOCH_BLOCKS: u64 = 1440;
/// A bond created in epoch `c` is first eligible to attest epoch `c + 2` on the dev; one epoch
/// on chains with day-long epochs ([`StakeParams::activation_delay_epochs`]).
pub const ACTIVATION_DELAY_EPOCHS: u64 = 2;
/// Epochs at least this long (one day at 30 s, main and test) activate a bond after one epoch.
pub const DAY_EPOCH_BLOCKS: u64 = 2880;

/// The activation delay of a chain with `epoch_blocks`-long epochs, before the unlock lag cap.
pub const fn activation_delay_for(epoch_blocks: u64) -> u64 {
    if epoch_blocks >= DAY_EPOCH_BLOCKS {
        1
    } else {
        ACTIVATION_DELAY_EPOCHS
    }
}
/// Evidence window on the dev and on main. A bond can exit only at an epoch `>= unlock_epoch +
/// 7`, so every attestation (all at epochs `< unlock_epoch`) stays slashable for at least 7
/// epochs, the claim maturity in epochs ([`StakeParams::unlock_lag_epochs`]).
pub const UNLOCK_LAG_EPOCHS: u64 = 7;
/// Fixed terms. The bond attests epochs `[activation, activation + term)`. Stake statement
/// v2 only (chains with note version 2): stake statement v3 has open-ended bonds
/// ([`OPEN_TERM_EPOCHS`]).
pub const TERM_MENU_EPOCHS: [u64; 4] = [30, 90, 180, 360];
/// Fixed denominations in whole coins (1k / 10k / 100k), stake statement v2.
pub const DENOMINATION_COINS: [u64; 3] = [1_000, 10_000, 100_000];
const ATOMIC_UNITS_PER_COIN: u64 = 10u64.pow(ATOMIC_DECIMALS);
/// The same denominations in atomic units.
pub const DENOMINATIONS: [Amount; 3] = [
    Amount::from_atomic(DENOMINATION_COINS[0] * ATOMIC_UNITS_PER_COIN),
    Amount::from_atomic(DENOMINATION_COINS[1] * ATOMIC_UNITS_PER_COIN),
    Amount::from_atomic(DENOMINATION_COINS[2] * ATOMIC_UNITS_PER_COIN),
];

/// Stake statement v3 (mainnet relation v3: the chains with note version 3,
/// `docs/wallet.md` "Staking on main"): bonds have no term. A creation names the term
/// `0` and the hidden bond's unlock epoch is [`OPEN_UNLOCK_EPOCH`]. The bond attests from its
/// activation until its owner's unbond request takes effect (the epoch after the request's), and
/// exits from `request epoch + 1 + UNLOCK_LAG_EPOCHS` (the ledger checks it against its record).
pub const OPEN_TERM_EPOCHS: u64 = 0;
/// The unlock epoch of an open-ended bond: none (`u64::MAX`, so `activation <= e < unlock` holds
/// for every epoch and the fixed-term programs' comparisons stay sound unchanged).
pub const OPEN_UNLOCK_EPOCH: u64 = u64::MAX;
/// Stake statement v3 denominations in whole coins: 100 is the minimum stake,
/// so the any-amount split leaves less than 100 Z0 liquid.
pub const DENOMINATION_COINS_V3: [u64; 4] = [100, 1_000, 10_000, 100_000];
/// The v3 denominations in atomic units.
pub const DENOMINATIONS_V3: [Amount; 4] = [
    Amount::from_atomic(DENOMINATION_COINS_V3[0] * ATOMIC_UNITS_PER_COIN),
    Amount::from_atomic(DENOMINATION_COINS_V3[1] * ATOMIC_UNITS_PER_COIN),
    Amount::from_atomic(DENOMINATION_COINS_V3[2] * ATOMIC_UNITS_PER_COIN),
    Amount::from_atomic(DENOMINATION_COINS_V3[3] * ATOMIC_UNITS_PER_COIN),
];

/// The denomination menu of fixed-term (`open == false`, v2) or open-ended (v3) bonds.
pub fn denominations_for(open: bool) -> &'static [Amount] {
    if open {
        &DENOMINATIONS_V3
    } else {
        &DENOMINATIONS
    }
}

const DUTY_DOMAIN: &[u8] = b"z0.stake.duty-id.v1";

/// The per-epoch checkpoint attestation duty. Other duties (governance, fast locks)
/// will use other labels and therefore never share vote nullifiers or tags with it.
pub fn checkpoint_duty_id() -> [u8; 32] {
    crate::short_tag(&hash_fields(DUTY_DOMAIN, &[b"checkpoint"]))
}

/// The finality session-key registration duty of key period `period` (finality design section 2.2): an
/// attestation with this duty registers its session key for period `period` and pays no claim.
/// One vote nullifier per (bond, epoch, period), so a bond registers at most once per period.
pub fn session_key_duty_id(period: u64) -> [u8; 32] {
    crate::short_tag(&hash_fields(DUTY_DOMAIN, &[b"session-key", &period.to_be_bytes()]))
}

/// The weekly session-key registration duty of week `week`: the key votes in every key period
/// of the week. One vote nullifier per (bond, epoch, week).
pub fn week_key_duty_id(week: u64) -> [u8; 32] {
    crate::short_tag(&hash_fields(DUTY_DOMAIN, &[b"week-key", &week.to_be_bytes()]))
}

/// Epoch of a block height (the dev epoch, [`EPOCH_BLOCKS`]).
pub const fn epoch_of_height(height: u64) -> u64 {
    height / EPOCH_BLOCKS
}

/// The two height constants the stake relations read, fixed per network profile and per proof
/// key set: the staking epoch length (bond creation and exit take their epoch from the
/// consuming height) and the reward-origin maturity (bond creation inputs). The activation
/// delay and the unlock lag follow from them: the lag is the maturity in whole epochs, at most
/// [`UNLOCK_LAG_EPOCHS`], and the delay [`activation_delay_for`] the epoch length, at most the
/// lag (2 / 7 on the dev, 1 / 7 on main, 1 / 1 on test).
///
/// [`StakeParams::DEV`] is the dev network's (1440 / 10,080, the values the relations always
/// had): every transport, output and key is unchanged. Mainnet emission v2 uses 2880 /
/// 20,160 ([`StakeParams::from_emission`] of `EmissionParams::main()`).
///
/// `note_version` is the chain's note version (2 or 3, `z0_relation::RECIPIENT_NOTE_VERSION` /
/// `TAGGED_NOTE_VERSION`): the inputs of a bond creation and the output of a bond exit are
/// ordinary notes of exactly this version, as in the payment relation, which does not mix
/// versions either. 2 unless set ([`StakeParams::with_note_version`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct StakeParams {
    pub epoch_blocks: u64,
    pub reward_maturity_blocks: u64,
    pub note_version: u16,
}

impl StakeParams {
    pub const DEV: Self = Self { epoch_blocks: EPOCH_BLOCKS, reward_maturity_blocks: 10_080, note_version: RECIPIENT_NOTE_VERSION };

    /// The profile's values (`EmissionParams::{staking_epoch_blocks, reward_maturity_blocks}`).
    pub const fn from_emission(e: &z0_core::EmissionParams) -> Self {
        Self { epoch_blocks: e.staking_epoch_blocks, reward_maturity_blocks: e.reward_maturity_blocks, note_version: RECIPIENT_NOTE_VERSION }
    }

    /// The same heights on a chain with note version `note_version`.
    pub const fn with_note_version(self, note_version: u16) -> Self {
        Self { note_version, ..self }
    }

    /// Nonzero epoch; a maturity of at least one epoch; note version 2 or 3.
    pub const fn is_valid(&self) -> bool {
        self.epoch_blocks > 0
            && self.reward_maturity_blocks >= self.epoch_blocks
            && (self.note_version == RECIPIENT_NOTE_VERSION || self.note_version == TAGGED_NOTE_VERSION)
    }

    /// The evidence window in epochs: a bond exits no earlier than this many epochs after its
    /// unlock epoch. The maturity in whole epochs, at most [`UNLOCK_LAG_EPOCHS`].
    pub const fn unlock_lag_epochs(&self) -> u64 {
        let lag = match self.reward_maturity_blocks.checked_div(self.epoch_blocks) {
            Some(n) => n,
            None => UNLOCK_LAG_EPOCHS,
        };
        if lag < UNLOCK_LAG_EPOCHS {
            lag
        } else {
            UNLOCK_LAG_EPOCHS
        }
    }

    /// Epochs from a bond's creation to its activation: [`activation_delay_for`] the epoch
    /// length, or the unlock lag when that is shorter.
    pub const fn activation_delay_epochs(&self) -> u64 {
        let lag = self.unlock_lag_epochs();
        let delay = activation_delay_for(self.epoch_blocks);
        if lag < delay {
            lag
        } else {
            delay
        }
    }

    /// The staking epoch of a height.
    pub const fn epoch_of(&self, height: u64) -> u64 {
        height / self.epoch_blocks
    }

    /// Stake statement v3: open-ended bonds, unbond requests and the ended set. It rides with
    /// mainnet relation v3, so it is on exactly for chains with note version 3 (main and test;
    /// a dev network with note version 2 keeps its fixed terms byte for byte).
    pub const fn open_bonds(&self) -> bool {
        self.note_version == TAGGED_NOTE_VERSION
    }

    /// This chain's denomination menu.
    pub fn denominations(&self) -> &'static [Amount] {
        denominations_for(self.open_bonds())
    }

    /// Whether `amount` is in this chain's menu.
    pub fn is_denomination(&self, amount: Amount) -> bool {
        self.denominations().contains(&amount)
    }
}

/// Menu of a fixed-term (`open == false`) or open-ended bond.
pub(crate) fn is_denomination_for(open: bool, amount: Amount) -> bool {
    denominations_for(open).contains(&amount)
}

pub(crate) fn is_menu_term(term: u64) -> bool {
    TERM_MENU_EPOCHS.contains(&term)
}

// The relation's delays are the profiles' (z0-core `EmissionParams`).
const _: () = {
    let profiles = [z0_core::EmissionParams::dev(), z0_core::EmissionParams::main(), z0_core::EmissionParams::test()];
    let mut i = 0;
    while i < profiles.len() {
        let e = profiles[i];
        let p = StakeParams::from_emission(e);
        assert!(p.is_valid());
        assert!(p.activation_delay_epochs() == e.staking_activation_epochs);
        assert!(p.unlock_lag_epochs() == e.staking_unlock_lag_epochs);
        i += 1;
    }
};

#[cfg(test)]
mod tests {
    use super::*;
    use z0_core::EmissionParams;

    #[test]
    fn delays_follow_the_maturity() {
        let main = StakeParams::from_emission(EmissionParams::main());
        let test = StakeParams::from_emission(EmissionParams::test());
        let (week, delays) = if z0_core::ONE_DAY { (2880, (1, 1)) } else { (20_160, (1, 7)) };
        assert_eq!((main.epoch_blocks, main.reward_maturity_blocks), (2880, week));
        assert_eq!((test.epoch_blocks, test.reward_maturity_blocks), (2880, 2880));
        assert_eq!((main.activation_delay_epochs(), main.unlock_lag_epochs()), delays);
        assert_eq!((test.activation_delay_epochs(), test.unlock_lag_epochs()), (1, 1));
        assert_eq!((StakeParams::DEV.activation_delay_epochs(), StakeParams::DEV.unlock_lag_epochs()), (2, 7));
        let short = StakeParams { epoch_blocks: 2880, reward_maturity_blocks: 2 * 2880 + 5, note_version: TAGGED_NOTE_VERSION };
        assert_eq!((short.activation_delay_epochs(), short.unlock_lag_epochs()), (1, 2));
        let half = StakeParams { epoch_blocks: 1440, ..short };
        assert_eq!((half.activation_delay_epochs(), half.unlock_lag_epochs()), (2, 4));
        let one = StakeParams { reward_maturity_blocks: 1440, ..half };
        assert_eq!((one.activation_delay_epochs(), one.unlock_lag_epochs()), (1, 1));
        assert_eq!((activation_delay_for(2879), activation_delay_for(2880), activation_delay_for(5760)), (2, 1, 1));
        assert!(!StakeParams { reward_maturity_blocks: 2879, ..test }.is_valid());
    }
}
