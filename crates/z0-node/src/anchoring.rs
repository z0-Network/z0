//! network.json `anchoring`: the approved anchor chains registry (docs/parent-anchoring.md).
//!
//! Absent = anchoring OFF: the network keeps its exact pre-anchoring rules (a dev network).
//! Present = `z0_mining::registry::AnchorParams`, set on the chain before the first block.
//! Consensus: every node of a network must have the identical block.
//!
//! JSON conventions: compact targets (`bits`) are 8 hex digits as in RPC output ("1e0ffff0");
//! block hashes are in display (RPC) order; treasury outputs are given as an address with its
//! kind (decoded and checked here) or as raw script hex.

use serde::{Deserialize, Serialize};
use z0_mining::addr;
use z0_mining::auxpow::PowHash;
use z0_mining::parents::ProofFamily;
use z0_mining::registry::{
    AnchorChain, AnchorParams, AnchorTreasury, AncestorInfo, DifficultyRule, HeaderFormat, Positions, ReducedRate, RelayCheckpoint, Subsidy,
    DOGE_AUX_CHAIN_ID,
};
use z0_mining::relay::compact_to_target;
use z0_mining::U320;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchoringPins {
    /// From this z0 height every seal must carry a valid anchor of its family.
    pub required_from: u64,
    /// DEV ONLY: QPoW seals keep today's rule (no anchor) while Quantus anchors are stubbed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dev_qpow_unanchored: bool,
    pub chains: Vec<AnchorChainPins>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorChainPins {
    pub id: u8,
    pub name: String,
    pub ticker: String,
    /// "sha256d" | "scrypt" | "qpow".
    pub families: Vec<String>,
    /// May be the AuxPoW parent itself.
    #[serde(default)]
    pub parent: bool,
    /// May sit next to z0 in the merged-mining tree with this chain id (Dogecoin: 98 = 0x62).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cochild_aux_chain_id: Option<u32>,
    pub activation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deactivation: Option<u64>,
    /// "bitcoin80-sha256d" | "bitcoin80-scrypt" | "doge-auxpow" | "dgb-multialgo" | "quantus".
    pub format: String,
    /// DigiByte only: `nOdoShapechangeInterval` (absent = mainnet's 864,000 s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub odo_shapechange_interval: Option<u32>,
    pub difficulty: DifficultyPins,
    pub checkpoint: CheckpointPins,
    pub freshness_n: u64,
    pub max_tip_age: u64,
    /// Health floor as compact bits: the easiest required target still counted healthy.
    pub floor_bits: String,
    pub max_headers_per_block: u32,
    pub treasury: TreasuryPins,
    #[serde(default = "yes")]
    pub bip34: bool,
}

fn yes() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "kebab-case")]
pub enum DifficultyPins {
    Fixed { bits: String },
    Retarget { interval: u64, timespan: u64, pow_limit: String, #[serde(default)] litecoin: bool },
    Digishield {
        timespan: u64,
        pow_limit: String,
        /// Testnet: `{"from_height": 157500, "after_seconds": 120}` (absent on mainnet).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_difficulty: Option<MinDifficultyPins>,
    },
    Asert { anchor_height: u64, anchor_bits: String, anchor_parent_time: u64, spacing: u64, half_life: u64, pow_limit: String },
    /// DigiByte MultiShield V4; absent fields take mainnet values.
    Multishield {
        #[serde(default = "dgb_pow_limit")]
        pow_limit: String,
        #[serde(default = "dgb_averaging_interval")]
        averaging_interval: u64,
        #[serde(default = "dgb_algo_spacing")]
        algo_spacing: u64,
        #[serde(default = "dgb_max_adjust_up")]
        max_adjust_up: u64,
        #[serde(default = "dgb_max_adjust_down")]
        max_adjust_down: u64,
        #[serde(default = "dgb_local_adjust")]
        local_adjust: u64,
    },
    /// Quantus: difficulty proven per header (read proofs); the health floor.
    QuantusStorageProof {
        #[serde(default = "quantus_min_difficulty")]
        min_difficulty: u64,
    },
}

/// pallet_qpow `get_min_difficulty` (2^17).
fn quantus_min_difficulty() -> u64 {
    131_072
}

fn dgb_pow_limit() -> String {
    "1e0fffff".into()
}
fn dgb_averaging_interval() -> u64 {
    10
}
fn dgb_algo_spacing() -> u64 {
    75
}
fn dgb_max_adjust_up() -> u64 {
    8
}
fn dgb_max_adjust_down() -> u64 {
    16
}
fn dgb_local_adjust() -> u64 {
    4
}

/// DigiByte mainnet MultiShield V4 (digibyte src/kernel/chainparams.cpp, read 2026-11-30).
pub fn dgb_mainnet_multishield() -> DifficultyPins {
    DifficultyPins::Multishield {
        pow_limit: dgb_pow_limit(),
        averaging_interval: dgb_averaging_interval(),
        algo_spacing: dgb_algo_spacing(),
        max_adjust_up: dgb_max_adjust_up(),
        max_adjust_down: dgb_max_adjust_down(),
        local_adjust: dgb_local_adjust(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinDifficultyPins {
    pub from_height: u64,
    pub after_seconds: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointPins {
    /// Display-order hex (as `getblockhash`).
    pub hash: String,
    pub height: u64,
    pub time: u64,
    pub bits: String,
    /// The checkpoint block's version (DigiByte: carries its algo).
    #[serde(default)]
    pub version: u32,
    /// Quantus: `CurrentDifficulty` in the checkpoint block's state (`state_getStorage` of
    /// `QPoW::CurrentDifficulty` at the checkpoint), as big-endian hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_difficulty: Option<String>,
    /// Big-endian hex (`chainwork` of `getblockheader`).
    pub chainwork: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<HistoryPins>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryPins {
    pub height: u64,
    pub time: u64,
    pub bits: String,
    #[serde(default)]
    pub version: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreasuryPins {
    /// An address of kind `address_kind`, decoded to its output script (or account id).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// "doge" | "dgb" | "ltc" | "xec" | "qtc".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_kind: Option<String>,
    /// Raw script (or Quantus account id) hex, instead of an address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script_hex: Option<String>,
    #[serde(default = "full_share")]
    pub share_ppm: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reduced: Option<ReducedPins>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subsidy: Option<SubsidyPins>,
}

fn full_share() -> u64 {
    1_000_000
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReducedPins {
    pub marker_script_hex: String,
    pub marker_min_ppm: u64,
    pub treasury_ppm: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubsidyPins {
    pub initial: u64,
    pub halving_interval: u64,
    #[serde(default)]
    pub tail: u64,
}

fn bits(s: &str, what: &str) -> Result<u32, String> {
    let v = u32::from_str_radix(s.trim_start_matches("0x"), 16).map_err(|_| format!("anchoring: {what} must be 8 hex digits"))?;
    compact_to_target(v).ok_or_else(|| format!("anchoring: {what} is not a valid compact target"))?;
    Ok(v)
}

fn raw_hash(s: &str) -> Result<[u8; 32], String> {
    hex::decode(s.trim_start_matches("0x")).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| "anchoring: checkpoint hash must be 64 hex digits".to_string())
}

fn display_hash(s: &str) -> Result<[u8; 32], String> {
    let mut h: [u8; 32] = hex::decode(s).ok().and_then(|b| b.try_into().ok()).ok_or("anchoring: checkpoint hash must be 64 hex digits")?;
    h.reverse();
    Ok(h)
}

/// The output script (or Quantus account id) of a treasury address of `kind`.
pub fn treasury_script(address: &str, kind: &str) -> Result<Vec<u8>, String> {
    let e = |err| format!("anchoring: treasury address {address} ({kind}): {err:?}");
    match kind {
        "doge" => addr::base58_script(address, addr::DOGE_P2PKH, addr::DOGE_P2SH).map_err(e),
        "dgb" if address.starts_with("dgb1") => addr::segwit_v0_script(address, addr::DGB_HRP).map_err(e),
        "dgb" => addr::base58_script(address, addr::DGB_P2PKH, addr::DGB_P2SH).map_err(e),
        "ltc" if address.starts_with("ltc1") => addr::segwit_v0_script(address, "ltc").map_err(e),
        // Litecoin P2SH: 0x32 (M...) and the legacy 0x05 (3...).
        "ltc" => addr::base58_script(address, 0x30, 0x32).or_else(|_| addr::base58_script(address, 0x30, 0x05)).map_err(e),
        "xec" => addr::cashaddr_script(address, "ecash").map_err(e),
        "qtc" => addr::ss58_account(address, addr::QUANTUS_SS58).map(|a| a.to_vec()).map_err(e),
        _ => Err(format!("anchoring: unknown address kind `{kind}`")),
    }
}

impl AnchoringPins {
    /// The consensus registry. `dev`: whether the network is a dev one (only dev networks may use
    /// `dev_qpow_unanchored` or unset (all-zero) checkpoints).
    pub fn params(&self, dev: bool) -> Result<AnchorParams, String> {
        if self.dev_qpow_unanchored && !dev {
            return Err("anchoring: dev_qpow_unanchored is dev-only".into());
        }
        let chains = self.chains.iter().map(|c| c.entry(dev)).collect::<Result<Vec<_>, _>>()?;
        Ok(AnchorParams { chains, required_from: self.required_from, dev_qpow_unanchored: self.dev_qpow_unanchored })
    }
}

impl AnchorChainPins {
    fn entry(&self, dev: bool) -> Result<AnchorChain, String> {
        let families = self
            .families
            .iter()
            .map(|f| match f.as_str() {
                "sha256d" => Ok(ProofFamily::Sha256dAuxPow),
                "scrypt" => Ok(ProofFamily::ScryptAuxPow),
                "qpow" => Ok(ProofFamily::QuantusQpow),
                o => Err(format!("anchoring: unknown family `{o}`")),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let format = match self.format.as_str() {
            "bitcoin80-sha256d" => HeaderFormat::Bitcoin80(PowHash::Sha256d),
            "bitcoin80-scrypt" => HeaderFormat::Bitcoin80(PowHash::Scrypt),
            "doge-auxpow" => HeaderFormat::DogeAuxPow,
            "dgb-multialgo" => HeaderFormat::DgbMultiAlgo { odo_interval: self.odo_shapechange_interval.unwrap_or(864_000) },
            "quantus" => HeaderFormat::QuantusSubstrate,
            o => return Err(format!("anchoring: unknown header format `{o}`")),
        };
        let difficulty = match &self.difficulty {
            DifficultyPins::Fixed { bits: b } => DifficultyRule::Fixed { bits: bits(b, "difficulty.bits")? },
            DifficultyPins::Retarget { interval, timespan, pow_limit, litecoin } => {
                DifficultyRule::Retarget { interval: *interval, timespan: *timespan, pow_limit: bits(pow_limit, "pow_limit")?, litecoin: *litecoin }
            }
            DifficultyPins::Digishield { timespan, pow_limit, min_difficulty } => DifficultyRule::DigiShield {
                timespan: *timespan,
                pow_limit: bits(pow_limit, "pow_limit")?,
                min_difficulty: min_difficulty.map(|m| z0_mining::registry::MinDifficulty { from_height: m.from_height, after_seconds: m.after_seconds }),
            },
            DifficultyPins::Asert { anchor_height, anchor_bits, anchor_parent_time, spacing, half_life, pow_limit } => DifficultyRule::Asert {
                anchor_height: *anchor_height,
                anchor_bits: bits(anchor_bits, "anchor_bits")?,
                anchor_parent_time: *anchor_parent_time,
                spacing: *spacing,
                half_life: *half_life,
                pow_limit: bits(pow_limit, "pow_limit")?,
            },
            DifficultyPins::Multishield { pow_limit, averaging_interval, algo_spacing, max_adjust_up, max_adjust_down, local_adjust } => DifficultyRule::MultiShield {
                pow_limit: bits(pow_limit, "pow_limit")?,
                averaging_interval: *averaging_interval,
                algo_spacing: *algo_spacing,
                max_adjust_up: *max_adjust_up,
                max_adjust_down: *max_adjust_down,
                local_adjust: *local_adjust,
            },
            DifficultyPins::QuantusStorageProof { min_difficulty } => DifficultyRule::QuantusStorageProof { min_difficulty: *min_difficulty },
        };
        let cp = &self.checkpoint;
        // Bitcoin-family hashes are written in display (byte-reversed) order; Quantus hashes are
        // written as the Quantus RPC prints them, which is already the raw byte order.
        let hash = if self.format == "quantus" { raw_hash(&cp.hash)? } else { display_hash(&cp.hash)? };
        if hash == [0; 32] && !dev {
            return Err(format!("anchoring: chain {} has no checkpoint (fill it from the chain's headers at release time)", self.ticker));
        }
        let checkpoint = RelayCheckpoint {
            hash,
            height: cp.height,
            time: cp.time,
            bits: bits(&cp.bits, "checkpoint.bits")?,
            cumulative_work: U320::from_be_hex(cp.chainwork.trim_start_matches("0x")).ok_or("anchoring: checkpoint chainwork must be hex")?,
            version: cp.version,
            next_difficulty: match &cp.next_difficulty {
                None => None,
                Some(h) => {
                    let v = hex::decode(h.trim_start_matches("0x")).map_err(|_| "anchoring: next_difficulty must be hex")?;
                    if v.len() > 64 {
                        return Err("anchoring: next_difficulty is a U512".into());
                    }
                    let mut d = [0u8; 64];
                    d[64 - v.len()..].copy_from_slice(&v);
                    Some(d)
                }
            },
            history: cp
                .history
                .iter()
                .map(|h| Ok(AncestorInfo { height: h.height, time: h.time, bits: bits(&h.bits, "history.bits")?, version: h.version }))
                .collect::<Result<_, String>>()?,
        };
        let t = &self.treasury;
        let script = match (&t.address, &t.address_kind, &t.script_hex) {
            (Some(a), Some(k), None) => treasury_script(a, k)?,
            (None, None, Some(h)) => hex::decode(h).map_err(|_| "anchoring: treasury script_hex is not hex")?,
            _ => return Err("anchoring: treasury needs either address + address_kind or script_hex".into()),
        };
        let treasury = AnchorTreasury {
            script,
            share_ppm: t.share_ppm,
            reduced: t
                .reduced
                .as_ref()
                .map(|r| Ok::<_, String>(ReducedRate { marker_script: hex::decode(&r.marker_script_hex).map_err(|_| "anchoring: marker script hex")?, marker_min_ppm: r.marker_min_ppm, treasury_ppm: r.treasury_ppm }))
                .transpose()?,
            subsidy: t.subsidy.map(|s| Subsidy { initial: s.initial, halving_interval: s.halving_interval, tail: s.tail }),
        };
        Ok(AnchorChain {
            id: self.id,
            name: self.name.clone(),
            ticker: self.ticker.clone(),
            families,
            positions: Positions { parent: self.parent, cochild: self.cochild_aux_chain_id },
            activation: self.activation,
            deactivation: self.deactivation,
            format,
            difficulty,
            checkpoint,
            freshness_n: self.freshness_n,
            max_tip_age: self.max_tip_age,
            floor_target: compact_to_target(bits(&self.floor_bits, "floor_bits")?).expect("checked"),
            max_headers_per_block: self.max_headers_per_block,
            treasury,
            bip34: self.bip34,
        })
    }
}

/// Treasury addresses for the main and test profiles (docs/parent-anchoring.md section 3). Output scripts
/// are network-independent, so testnets pay the same scripts.
pub const DGB_TREASURY: &str = "dgb1q0yaxj5xd3vusjg7mmez735wszdt6we8jw7d2e9";
pub const DOGE_TREASURY: &str = "DFGK9dhSzEFQihBB5DrtfrAc3tAFy2nKXj";
/// The Quantus treasury: the wormhole account of
/// [`QTC_TREASURY_INNER_HASH`]. Since Quantus PR #437 block rewards go only to a wormhole account
/// H(inner hash), so the QPoW miners run `--rewards-inner-hash` with that inner hash.
pub const QTC_TREASURY: &str = "qzkdzwj1WpDCebTbTCsNuBw49d11tD8SFSV7FwkfFcXqLC8pD";
/// The rewards preimage (inner hash) of [`QTC_TREASURY`].
pub const QTC_TREASURY_INNER_HASH: &str = "f44839bda2b3ff14433c7f656ecfb28b59d28b31a1fb5b0d603b72a143cb6f7b";
pub const LTC_TREASURY: &str = "ltc1q2pf74ee59ret0g8735dz4m37xh99exyzyu3vgv";

/// Registry ids (stable across profiles).
pub const ID_DGB: u8 = 1;
pub const ID_DOGE: u8 = 2;
pub const ID_QTC: u8 = 3;
pub const ID_LTC: u8 = 4;

fn treasury_addr(address: &str, kind: &str, subsidy: Option<SubsidyPins>) -> TreasuryPins {
    TreasuryPins { address: Some(address.into()), address_kind: Some(kind.into()), script_hex: None, share_ppm: 1_000_000, reduced: None, subsidy }
}

fn unset_checkpoint(bits: &str) -> CheckpointPins {
    CheckpointPins { hash: "00".repeat(32), height: 0, time: 0, bits: bits.into(), version: 0, next_difficulty: None, chainwork: "0".into(), history: vec![] }
}

/// The approved anchor set for the main and test profiles: DigiByte (SHA256d and Scrypt
/// lanes), Dogecoin (Scrypt, parent or co-child), Quantus (QPoW) and Litecoin (Scrypt parent),
/// with the treasury addresses. Checkpoints are unset here: release tooling fills them from each chain's headers
/// (`params` refuses unset checkpoints off-dev).
pub fn approved_registry(activation: u64) -> Vec<AnchorChainPins> {
    vec![
        AnchorChainPins {
            id: ID_DGB,
            name: "DigiByte".into(),
            ticker: "DGB".into(),
            families: vec!["sha256d".into(), "scrypt".into()],
            parent: true,
            cochild_aux_chain_id: None,
            activation,
            deactivation: None,
            format: "dgb-multialgo".into(),
            odo_shapechange_interval: None,
            difficulty: dgb_mainnet_multishield(),
            checkpoint: unset_checkpoint("1d00ffff"),
            freshness_n: 20,
            max_tip_age: 7200,
            floor_bits: "1d00ffff".into(),
            max_headers_per_block: 64,
            treasury: treasury_addr(DGB_TREASURY, "dgb", None),
            bip34: true,
        },
        AnchorChainPins {
            id: ID_DOGE,
            name: "Dogecoin".into(),
            ticker: "DOGE".into(),
            families: vec!["scrypt".into()],
            parent: true,
            cochild_aux_chain_id: Some(DOGE_AUX_CHAIN_ID),
            activation,
            deactivation: None,
            format: "doge-auxpow".into(),
            odo_shapechange_interval: None,
            // Mainnet DigiShield since 145,000 [verify against dogecoin chainparams at release].
            difficulty: DifficultyPins::Digishield { timespan: 60, pow_limit: "1e0fffff".into(), min_difficulty: None },
            checkpoint: unset_checkpoint("1e0fffff"),
            freshness_n: 5,
            max_tip_age: 7200,
            // Release tooling: 16 x the checkpoint target (design 3.2: 1/16 of its difficulty).
            floor_bits: "1e0fffff".into(),
            max_headers_per_block: 32,
            // 10,000 DOGE per block since 600,000 (koinu).
            treasury: treasury_addr(DOGE_TREASURY, "doge", Some(SubsidyPins { initial: 0, halving_interval: 0, tail: 1_000_000_000_000 })),
            bip34: true,
        },
        AnchorChainPins {
            id: ID_QTC,
            name: "Quantus".into(),
            ticker: "QTC".into(),
            families: vec!["qpow".into()],
            parent: true,
            cochild_aux_chain_id: None,
            activation,
            deactivation: None,
            format: "quantus".into(),
            odo_shapechange_interval: None,
            difficulty: DifficultyPins::QuantusStorageProof { min_difficulty: quantus_min_difficulty() },
            checkpoint: unset_checkpoint("1d00ffff"),
            freshness_n: 25,
            max_tip_age: 7200,
            floor_bits: "1d00ffff".into(),
            max_headers_per_block: 64,
            treasury: treasury_addr(QTC_TREASURY, "qtc", None),
            bip34: false,
        },
        AnchorChainPins {
            id: ID_LTC,
            name: "Litecoin".into(),
            ticker: "LTC".into(),
            families: vec!["scrypt".into()],
            parent: true,
            cochild_aux_chain_id: None,
            activation,
            deactivation: None,
            format: "bitcoin80-scrypt".into(),
            odo_shapechange_interval: None,
            // litecoin src/chainparams.cpp: 3.5 days at 150 s (2016 blocks), powLimit
            // 00000fff...ff; pow.cpp: full-period look-back and the 1-bit overflow shift.
            difficulty: DifficultyPins::Retarget { interval: 2016, timespan: 302_400, pow_limit: "1e0fffff".into(), litecoin: true },
            checkpoint: unset_checkpoint("1e0fffff"),
            freshness_n: 3,
            max_tip_age: 7200,
            floor_bits: "1e0fffff".into(),
            max_headers_per_block: 32,
            // 50 LTC halving every 840,000 blocks, no tail (litoshi).
            treasury: treasury_addr(LTC_TREASURY, "ltc", Some(SubsidyPins { initial: 5_000_000_000, halving_interval: 840_000, tail: 0 })),
            bip34: true,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approved_registry_decodes_owner_addresses_and_refuses_unset_checkpoints_off_dev() {
        let mut pins = AnchoringPins { required_from: 0, dev_qpow_unanchored: false, chains: approved_registry(0) };
        // A Quantus checkpoint also needs its proven next difficulty (release tooling fills it).
        pins.chains[2].checkpoint.next_difficulty = Some("020000".into());
        assert!(pins.params(false).unwrap_err().contains("no checkpoint"));
        let p = pins.params(true).unwrap();
        let script = |id| hex::encode(&p.chain(id).unwrap().treasury.script);
        assert_eq!(script(ID_DGB), "0014793a6950cd8b390923dbde45e8d1d01357a764f2");
        assert_eq!(script(ID_DOGE), "76a9146f0eb21fc9ac9463d96da8dc42e08862c5798af488ac");
        assert_eq!(script(ID_QTC), "3471d7e76f686b1a8fa5e36d8f6f7a13597e5b7b08adb8d03cc3098f4e4014cb");
        assert_eq!(script(ID_LTC), "00145053eae73428f2b7a0fe8d1a2aee3e35ca5c9882");
        let ltc = p.chain(ID_LTC).unwrap();
        assert_eq!(ltc.difficulty, z0_mining::registry::DifficultyRule::Retarget { interval: 2016, timespan: 302_400, pow_limit: 0x1e0f_ffff, litecoin: true });
        assert_eq!((ltc.families.clone(), ltc.positions, ltc.freshness_n, ltc.bip34), (vec![ProofFamily::ScryptAuxPow], Positions { parent: true, cochild: None }, 3, true));
        let s = ltc.treasury.subsidy.unwrap();
        assert_eq!((s.at(0), s.at(3_223_584), s.at(3_360_000)), (5_000_000_000, 625_000_000, 312_500_000));
        // A seal carrying the treasury inner hash pays that account (R5).
        let inner: [u8; 32] = hex::decode(QTC_TREASURY_INNER_HASH).unwrap().try_into().unwrap();
        assert_eq!(hex::encode(z0_qpow::rewards_account(&inner).unwrap()), script(ID_QTC));
        p.validate(0x7A30).unwrap();
        assert!(p.chain(ID_DGB).unwrap().unimplemented().is_none(), "all five DigiByte algos are verified");
        assert!(p.chain(ID_QTC).unwrap().unimplemented().is_none());
        assert_eq!(p.chain(ID_QTC).unwrap().checkpoint.next_difficulty.unwrap()[61..], [2, 0, 0]);
        assert!(p.chain(ID_DOGE).unwrap().unimplemented().is_none());
        // JSON round trip (network.json block).
        let json = serde_json::to_string_pretty(&pins).unwrap();
        assert_eq!(serde_json::from_str::<AnchoringPins>(&json).unwrap(), pins);
    }

    #[test]
    fn dev_only_flags_and_bad_addresses() {
        let mut pins = AnchoringPins { required_from: 0, dev_qpow_unanchored: true, chains: vec![] };
        assert!(pins.params(false).is_err());
        assert!(pins.params(true).is_ok());
        pins.chains = approved_registry(0);
        pins.chains[1].treasury.address = Some("DFGK9dhSzEFQihBB5DrtfrAc3tAFy2nKXk".into());
        assert!(pins.params(true).unwrap_err().contains("Checksum"));
        assert!(treasury_script(DOGE_TREASURY, "ltc").is_err(), "a Dogecoin address is not a Litecoin one");
        assert!(treasury_script(LTC_TREASURY, "dgb").is_err());
        assert!(treasury_script("ltc1q2pf74ee59ret0g8735dz4m37xh99exyzyu3vgw", "ltc").is_err());
    }

    #[test]
    fn litecoin_p2sh_takes_both_version_bytes() {
        // One script hash (00..13) as a 0x32, a legacy 0x05 and a 0x30 (P2PKH) address.
        let p2sh = format!("a914{}87", "000102030405060708090a0b0c0d0e0f10111213");
        assert_eq!(hex::encode(treasury_script("M7uBSTV2qNDHDe2tHfNMqhFkZucgRMpJQk", "ltc").unwrap()), p2sh);
        assert_eq!(hex::encode(treasury_script("31h38a54tFMrR8kzBnP2241MFD2EUHtGha", "ltc").unwrap()), p2sh);
        assert_eq!(hex::encode(treasury_script("LKDyUEtTR1HXamkiEphisSiBJu6o3ZPE34", "ltc").unwrap()), "76a914000102030405060708090a0b0c0d0e0f1011121388ac");
        assert!(treasury_script("31h38a54tFMrR8kzBnP2241MFD2EUHtGhb", "ltc").is_err());
        assert!(treasury_script("31h38a54tFMrR8kzBnP2241MFD2EUHtGha", "doge").is_err());
        assert_eq!(crate::profile::aux_treasury_hex("ltc:31h38a54tFMrR8kzBnP2241MFD2EUHtGha").unwrap(), p2sh);
        assert_eq!(crate::profile::aux_treasury_hex("ltc:M7uBSTV2qNDHDe2tHfNMqhFkZucgRMpJQk").unwrap(), p2sh);
    }
}

/// Add-chain payloads of registry updates: one `AnchorChainPins` as JSON (the same format as
/// network.json `anchoring.chains`).
pub struct PinsCodec {
    /// Dev networks may add chains with an unset checkpoint.
    pub dev: bool,
}

impl z0_mining::governance::ChainSpecCodec for PinsCodec {
    fn decode(&self, payload: &[u8]) -> Result<AnchorChain, String> {
        let pins: AnchorChainPins = serde_json::from_slice(payload).map_err(|e| format!("add chain: not a chain spec: {e}"))?;
        pins.entry(self.dev)
    }
}
