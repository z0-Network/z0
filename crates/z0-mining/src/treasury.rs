//! External-revenue treasury rule (SOAP-style).
//!
//! All of what a merged-mined parent block pays to its miner goes to the z0 treasury (used for
//! buybacks); miners are rewarded only in z0, through the pools. z0 consensus enforces it on
//! every z0 block: a parent block that does not pay the treasury is not a valid z0 seal.
//!
//! With anchoring on, the parent is always a registry chain and its per-chain rule
//! (`anchor::check_treasury`, R5) replaces this one. The rule below applies to seals without
//! anchors (networks without anchoring, blocks below `required_from`).
//!
//! **AuxPoW parents (SHA256d: eCash and the open SHA256d library; Scrypt: Litecoin and the open
//! Scrypt library).** The seal carries the full parent coinbase, merkle-bound to the parent
//! header, so z0 reads its outputs. The treasury output(s) must carry at least `share_ppm` of
//! the coinbase's total output value:
//! - Default: 100% (the whole coinbase is the miner's to direct).
//! - A parent whose protocol takes a mandatory cut first gets the remainder instead, only when
//!   that cut is visibly paid. eCash: 58% = everything left after the 32% miner fund and the
//!   10% Avalanche staking reward, applied only if the coinbase pays the eCash miner-fund
//!   script at least 32%.
//! - Residual risk: z0 cannot tell which SHA256d chain a parent is, and the
//!   eCash staking payee varies, so on ANOTHER SHA256d chain a pool could claim the eCash rate:
//!   pay 32% to the eCash miner-fund script, 58% to the treasury, and keep up to 10%. Closing
//!   this needs parent-chain identification (e.g. following parent headers). Not done.
//!
//! Quantus (QPoW). A Quantus block pays its whole reward to one address, derived from the
//! rewards preimage in the block header (pallet mining-rewards). The seal carries the unsealed
//! header, so z0 requires that preimage to be the treasury's: 100% of the QTC reward.
//!
//! Split. From `WorkParams::parent_split_height` the miners keep a share of every parent
//! reward: 5% for the first two months, then 10%, rising 5% a quarter to 45% and 15% a
//! quarter after that (`SPLIT_MINER_PPM`); the treasury output only has to carry the rest.
//! From `WorkParams::treasury_end_height` (main and test: 3,153,601) nothing is owed and the
//! miners keep 100%, whatever step the schedule is at. Quantus cannot split one block, so its share is taken across
//! blocks: `quantus_miner_slot` gives the miners' heights, on which any rewards preimage is
//! accepted.
//!
//! Limit: z0 only sees parent blocks that are submitted as z0 blocks. A pool
//! can mine a parent chain without sealing z0 and keep everything; it then gets no z0 reward.

use crate::auxpow::{coinbase_outputs, AuxPow};

pub const PPM: u64 = 1_000_000;

/// Blocks of the opening miner share (two months at 30 s), counted from the split height.
pub const SPLIT_INTRO: u64 = 175_200;

/// Opening miner share (ppm) during [`SPLIT_INTRO`].
pub const SPLIT_INTRO_PPM: u64 = 50_000;

/// After the opening share, parent rewards move to the miners in steps of this many z0
/// blocks (three months at 30 s).
pub const SPLIT_STEP: u64 = 262_800;

/// Blocks from the split height to the full miner share of the schedule (three years at 30 s).
/// On main and test the treasury rule ends earlier, at `WorkParams::treasury_end_height`.
pub const SPLIT_FULL: u64 = 3_153_600;

/// Miner share of parent rewards (ppm) per step after the opening share: +5% a quarter to
/// 45%, then +15%. The last step lasts until [`SPLIT_FULL`] or the end of the treasury rule,
/// whichever comes first.
pub const SPLIT_MINER_PPM: [u64; 11] = [
    100_000, 150_000, 200_000, 250_000, 300_000, 350_000, 400_000, 450_000, 600_000, 750_000, 900_000,
];

/// Miner share of parent rewards (ppm) at z0 height `height`, for a split from `split_height`
/// (0 = no split). The schedule is counted from the split height.
pub fn split_miner_ppm(split_height: u64, height: u64) -> u64 {
    if split_height == 0 || height < split_height {
        return 0;
    }
    let blocks = height - split_height;
    if blocks >= SPLIT_FULL {
        return PPM;
    }
    if blocks < SPLIT_INTRO {
        return SPLIT_INTRO_PPM;
    }
    let step = (blocks - SPLIT_INTRO) / SPLIT_STEP;
    SPLIT_MINER_PPM.get(step as usize).copied().unwrap_or(SPLIT_MINER_PPM[10])
}

/// Treasury amount a parent reward of `base` units must carry: `share_ppm` of it, less the
/// miners' `miner_ppm` of that, rounded up.
pub fn treasury_due_amount(base: u64, share_ppm: u64, miner_ppm: u64) -> u64 {
    let num = base as u128 * share_ppm as u128 * (PPM - miner_ppm.min(PPM)) as u128;
    num.div_ceil(PPM as u128 * PPM as u128) as u64
}

/// Is the Quantus block at height `number` the miners'? A Quantus block pays one account, so
/// the split is made across blocks: of every run of heights, `miner_ppm` of them go to the
/// miners, spread evenly and fixed by height, so a pool knows the slot before it mines. Only a
/// Quantus anchor proves `number`: without one (dev networks) a miner can name any slot.
pub fn quantus_miner_slot(number: u64, miner_ppm: u64) -> bool {
    let m = miner_ppm.min(PPM) as u128;
    let n = number as u128;
    n > 0 && n * m / PPM as u128 > (n - 1) * m / PPM as u128
}

/// eCash miner fund (ecash:prfhcnyqnl5cgrnmlfmms675w93ld7mvvqd0y8lz07, P2SH).
pub const ECASH_MINER_FUND_SCRIPT: [u8; 23] = [
    0xa9, 0x14, 0xd3, 0x7c, 0x4c, 0x80, 0x9f, 0xe9, 0x84, 0x0e, 0x7b, 0xfa, 0x77, 0xb8, 0x6b, 0xd4, 0x71, 0x63, 0xf6,
    0xfb, 0x6c, 0x60, 0x87,
];

/// A parent whose protocol takes a mandatory, visible cut before the miner's share.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReducedShare {
    pub name: &'static str,
    /// The mandatory output that identifies the parent and proves its cut was paid.
    pub marker_script: Vec<u8>,
    /// Minimum share of total coinbase value paid to `marker_script`.
    pub marker_min_ppm: u64,
    /// Treasury share of total coinbase value when the marker is satisfied.
    pub treasury_ppm: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreasuryParams {
    /// Treasury scriptPubKey on SHA256d parents (same script bytes on every such chain).
    pub sha256d_script: Vec<u8>,
    /// Treasury share when no reduced profile applies (1_000_000 = 100%).
    pub sha256d_default_ppm: u64,
    pub sha256d_reduced: Vec<ReducedShare>,
    /// Quantus rewards preimage (the treasury node's `--rewards-inner-hash`).
    pub quantus_rewards_preimage: [u8; 32],
}

impl TreasuryParams {
    /// Development placeholders, not real treasury keys.
    pub fn dev() -> Self {
        Self {
            sha256d_script: [vec![0xa9, 0x14], vec![0x7A; 20], vec![0x87]].concat(),
            sha256d_default_ppm: 1_000_000,
            sha256d_reduced: vec![ReducedShare {
                name: "eCash",
                marker_script: ECASH_MINER_FUND_SCRIPT.to_vec(),
                marker_min_ppm: 320_000,
                treasury_ppm: 580_000,
            }],
            quantus_rewards_preimage: [0x7A; 32],
        }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if self.sha256d_script.is_empty() || self.sha256d_default_ppm > PPM {
            return Err("treasury script must be set and shares <= 100%");
        }
        for r in &self.sha256d_reduced {
            if r.marker_script.is_empty() || r.marker_min_ppm + r.treasury_ppm > PPM || r.marker_script == self.sha256d_script {
                return Err("reduced share must have a distinct marker and fit within 100%");
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TreasuryError {
    /// Parent coinbase could not be parsed.
    Coinbase,
    /// Coinbase pays nothing at all.
    EmptyCoinbase,
    /// Treasury paid less than required: (paid, required minimum), parent base units.
    Underpaid { paid: u64, required: u64 },
    /// Quantus block pays a rewards preimage other than the treasury's.
    QuantusRewardsNotTreasury,
}

/// Required treasury share (ppm of total) for a coinbase with these outputs.
pub fn required_sha256d_ppm(p: &TreasuryParams, outputs: &[(u64, Vec<u8>)], total: u64) -> u64 {
    let paid_to = |script: &[u8]| outputs.iter().filter(|(_, s)| s == script).map(|(v, _)| *v as u128).sum::<u128>();
    p.sha256d_reduced
        .iter()
        .filter(|r| paid_to(&r.marker_script) * PPM as u128 >= total as u128 * r.marker_min_ppm as u128)
        .map(|r| r.treasury_ppm)
        .min()
        .unwrap_or(p.sha256d_default_ppm)
}

pub fn check_sha256d(p: &TreasuryParams, auxpow: &AuxPow, miner_ppm: u64) -> Result<(), TreasuryError> {
    let outputs = coinbase_outputs(&auxpow.coinbase_tx).map_err(|_| TreasuryError::Coinbase)?;
    let total: u64 = outputs.iter().map(|(v, _)| v).sum();
    if total == 0 {
        return Err(TreasuryError::EmptyCoinbase);
    }
    let ppm = required_sha256d_ppm(p, &outputs, total);
    let paid: u64 = outputs.iter().filter(|(_, s)| *s == p.sha256d_script).map(|(v, _)| v).sum();
    let required = treasury_due_amount(total, ppm, miner_ppm);
    if paid < required {
        return Err(TreasuryError::Underpaid { paid, required });
    }
    Ok(())
}

pub fn check_quantus(p: &TreasuryParams, seal: &z0_qpow::QuantusSeal, miner_ppm: u64) -> Result<(), TreasuryError> {
    if quantus_miner_slot(seal.header.number as u64, miner_ppm) {
        return Ok(());
    }
    if seal.header.rewards_preimage != p.quantus_rewards_preimage {
        return Err(TreasuryError::QuantusRewardsNotTreasury);
    }
    Ok(())
}
