//! Network parameters: `genesis.json` of main and test, `network.json` of dev networks
//! (`crate::profile`).

use std::path::Path;

use serde::{Deserialize, Serialize};
use z0_ledger::ChainParams;
use z0_mining::parents::ProofFamily;
use z0_mining::treasury::TreasuryParams;
use z0_mining::{FamilyParams, WorkParams, U320};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkParams {
    pub network: String,
    pub genesis_time: u64,
    /// SHA256d AuxPoW family initial target 2^bits.
    pub sha256d_target_bits: u32,
    /// Quantus QPoW family initial target 2^bits.
    pub qpow_target_bits: u32,
    /// Scrypt AuxPoW family (Litecoin parent) initial target 2^bits. Absent = a two-family
    /// network (older network.json files keep their exact rules).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scrypt_target_bits: Option<u32>,
    /// Exact initial target per family (32-byte big-endian hex), replacing 2^bits above. Written
    /// by `z0d genesis --initial-hashrate` so a launch starts near the real hashrate. Absent =
    /// 2^bits (older files keep their exact rules).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_targets: Option<InitialTargets>,
    /// ASERT half-life in seconds. Main and test: 600 (10 min). Absent = 172,800 (2 days,
    /// older files keep their exact rules).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asert_half_life: Option<u64>,
    /// Seconds a header time may run ahead of local UTC. Main and test: 300. Absent = 7200.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub future_limit: Option<u64>,
    /// Minimum header-time distance in seconds between two blocks of one proof family, with
    /// all families active. Main and test: 30. Absent = no minimum.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family_min_spacing: Option<u64>,
    /// The network-wide Quantus rewards preimage (inner hash, hex) of the SOAP rule, which
    /// `getinfo` and `getregistry` show to QPoW miners. Main and test: the owner's treasury inner
    /// hash (`anchoring::QTC_TREASURY_INNER_HASH`). Absent = the dev value 7a..7a.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quantus_rewards_preimage: Option<String>,
    /// The network-wide SOAP treasury of the AuxPoW families (hex scriptPubKey). A SHA256d or
    /// Scrypt parent coinbase that no parent-position anchor governs (for example a Litecoin
    /// parent carrying a Dogecoin co-child anchor) must pay all of its value to it. Main and
    /// test: required, the owner's script, a launch input (`z0d genesis --aux-treasury`); the
    /// node refuses to start without it and never uses the dev placeholder. Absent on a dev
    /// network = the dev placeholder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aux_treasury_script: Option<String>,
    pub aux_chain_id: u32,
    /// Maximum anchor age (blocks before the parent). Must cover finality_depth +
    /// payment_window + proving time (docs/payments.md).
    pub anchor_window: u64,
    /// Maximum age of a payment's reference height (blocks before the parent). Absent = 0: a
    /// payment must be proven against the exact parent (older network.json files).
    #[serde(default)]
    pub payment_window: u64,
    /// Depth finality: after every tip change the node finalizes `tip - finality_depth`.
    /// The bootstrap rule until staking checkpoints finalize. Absent = no finality.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finality_depth: Option<u64>,
    /// Hex `RecipientCapability` of the development fund (10% of every block reward).
    /// Required: files without it predate the 60/30/10 issuance rule and need a network reset.
    #[serde(default)]
    pub development_capability: String,
    /// The old OpenVM pins of payment suite 1. No longer supported: z0d refuses to start when
    /// they are present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payments: Option<PaymentPins>,
    /// Payment proof suites (AG-1; payment-air DESIGN 15). Every entry has its own suite
    /// id >= 2, activation and sunset heights, and pinned keys. Absent = payments are refused.
    /// A node refuses to start if an entry needs a verifier it was built without.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub payment_suites: Vec<PaymentSuitePins>,
    /// Payment suite forks: a new suite from one height, the suite it replaces refused from a
    /// later one. Absent = none. Main and test use the profile's compiled table
    /// (`profile::rules::PAYMENT_FORKS`) and may not carry their own. Not part of the
    /// validation tag, so a fork never changes what statements bind.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub payment_forks: Vec<PaymentSuiteFork>,
    /// Aggregated payments: one root proof per block for payments of the listed leaf suites,
    /// from a height. Absent = refused. Main and test use the profile's compiled rule
    /// (`profile::rules::AGGREGATION`); not part of the validation tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregation: Option<AggregationPins>,
    /// The merged-mining lock: from a height every anchor chain a seal's work mines is declared
    /// and pays its treasury. Absent = not scheduled. Main and test use the profile's compiled
    /// rule (`profile::rules::AUX_LOCK_HEIGHT`); not part of the validation tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aux_lock: Option<AuxLockPins>,
    /// First height whose header commits to the chain state after its parent
    /// (`z0_ledger::ChainState`). Absent = never. Main and test use the 2.0.0 fork height
    /// (`profile::rules::WEEKLY_KEYS_FROM`); not part of the validation tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_commitments: Option<u64>,
    /// First height of the parent reward split (`z0_mining::treasury::split_miner_ppm`).
    /// Absent = no split. Main and test use the profile's compiled rule
    /// (`profile::rules::PARENT_SPLIT_HEIGHT`); not part of the validation tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_split: Option<u64>,
    /// DEV ONLY, NOT PRIVATE: accept stake transactions verified by running the P1 native
    /// relation on revealed witnesses (z0d must be built with `dev-stake-native`; refused on
    /// main and test). Absent/false = stake transactions are refused.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dev_stake_native: bool,
    /// DEV ONLY: the dev emission with the long staking claim window from epoch 10
    /// (`EmissionParams::dev_long_claim_window`), to rehearse the window main gets at height
    /// 60,480. Refused with a profile.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dev_long_claim_window: bool,
    /// DEV ONLY: `dev_long_claim_window` plus duty-weighted staking claims from epoch 22
    /// (`EmissionParams::dev_upgrade_rehearsal`), to rehearse the 2027 upgrade. Refused with a
    /// profile.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dev_duty_weighted_claims: bool,
    /// The old OpenVM pins of stake suite 1. No longer supported: z0d refuses to start when
    /// they are present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staking_proofs: Option<crate::stake_verifier::StakingProofPins>,
    /// Further stake proof suites (AG-1; stake-air DESIGN 9). `dev_stake_native` above is
    /// suite 1; every entry here has its own suite id >= 2,
    /// activation and sunset heights, and pinned keys (`sa2-v1`: stake-air). Absent = only
    /// suite 1. A node refuses to start if an entry needs a verifier it was built without.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stake_suites: Vec<crate::stake_suites::StakeSuitePins>,
    /// Staking-checkpoint finality (S2a, docs/finality.md). Absent = depth finality only
    /// (older files keep their exact rules). Consensus: every node of a network must agree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finality: Option<FinalityPins>,
    /// Parent anchoring (docs/parent-anchoring.md): the approved anchor chains registry.
    /// Absent = anchoring OFF (dev networks only; mainnet rules require it from genesis).
    /// Consensus: every node of a network must agree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchoring: Option<crate::anchoring::AnchoringPins>,
    /// Network profile with mainnet rules (`main`, `test`, or `dev` with mainnet rules;
    /// `crate::profile`): emission v2 recipients and dev options. Absent = a dev network with
    /// dev rules. Consensus: written by `z0d genesis`, every node of a network must agree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<crate::profile::ProfilePins>,
    /// Encoding version of the notes this chain creates (`Ledger::set_note_version`): 3 =
    /// version 3 capabilities, openings with a subaddress tag, statements with an attachment
    /// (burns, address registrations). Absent = 2 (older files keep their exact rules).
    /// Consensus: every node of a network must agree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note_version: Option<u16>,
    /// Address registry rules (docs/short-addresses.md). Absent = no registry. Needs
    /// `note_version` 3. Consensus: every node of a network must agree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<RegistryPins>,
    /// Free address registration (docs/short-addresses.md). Absent = none. Needs `registry`.
    /// Main and test use the profile's compiled rule. Consensus: every node of a network must
    /// agree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub free_registration: Option<FreeRegPins>,
    /// Fee floor of payments (docs/payments.md). Absent = none. Needs `note_version` 3.
    /// Consensus: every node of a network must agree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_floor: Option<FeeFloorPins>,
    /// Reward accounts (docs/issuance.md). Absent = none. Needs the registry and emission v2.
    /// Consensus: every node of a network must agree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reward_accounts: Option<RewardAccountPins>,
    /// Protocol activation table: each protocol version and the height it activates at.
    /// Absent = version 1 from genesis. Main and test use the profile's compiled table
    /// (`profile::rules::PROTOCOL_ACTIVATIONS`); a later release adds its entry there. Not part
    /// of the validation tag, so adding a future activation never changes the tag of the
    /// genesis.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<Vec<ProtocolActivation>>,
    /// Owner-signed registry updates (docs/governance.md): the genesis key set, threshold and
    /// delay. Required on main and test. Absent = no registry updates (dev networks keep their
    /// exact rules). Consensus: every node of a network must agree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub governance: Option<GovernancePins>,
}

/// network.json `initial_targets`: each family's first target, 32-byte big-endian hex.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitialTargets {
    pub sha256d: String,
    pub qpow: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scrypt: Option<String>,
}

/// A target from 32-byte big-endian hex.
pub fn target_from_hex(text: &str) -> Result<U320, String> {
    let mut b: [u8; 32] = hex::decode(text.trim()).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| format!("initial target `{text}`: 32 bytes of hex"))?;
    b.reverse();
    Ok(U320::from_le_bytes(&b))
}

/// The target at which `hashrate` (hashes per second) finds one block per `spacing` seconds:
/// 2^256 / (hashrate x spacing), at most 2^255.
pub fn target_for_hashrate(hashrate: f64, spacing: u64) -> Result<U320, String> {
    let x = hashrate * spacing as f64;
    if !(x.is_finite() && x >= 2.0) {
        return Err(format!("initial hashrate {hashrate} is not a positive rate"));
    }
    // x = m x 2^k with 2^63 <= m < 2^64: target = 2^256 / x = (2^126 / m) x 2^(130 - k), and
    // 2^62 < 2^126 / m <= 2^63 fits a u64.
    let k = x.log2().floor() as i32 - 63;
    let m = (x / 2f64.powi(k)) as u128;
    let q = U320::from_u64(((1u128 << 126) / m) as u64);
    let shift = 256 - 126 - k;
    Ok(if shift >= 0 { q.checked_shl(shift as u32).unwrap_or(U320::pow2(255)) } else { q.shr_floor((-shift) as u32) }.min(U320::pow2(255)))
}

/// network.json `governance`: ML-DSA-87 public keys (hex), threshold and delay in blocks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernancePins {
    pub keys: Vec<String>,
    pub threshold: u8,
    pub delay: u64,
}

impl GovernancePins {
    pub fn params(&self) -> Result<z0_ledger::governance::GovernanceParams, String> {
        let keys = self
            .keys
            .iter()
            .enumerate()
            .map(|(i, k)| hex::decode(k.trim()).map_err(|_| format!("governance: key {i} is not hex")))
            .collect::<Result<Vec<_>, _>>()?;
        let p = z0_ledger::governance::GovernanceParams { keys, threshold: self.threshold, delay: self.delay };
        p.validate().map_err(|e| format!("governance: {e}"))?;
        Ok(p)
    }

    /// The deterministic dev key set (NOT secret): three keys, 2 of 3, the dev delay.
    pub fn dev() -> Self {
        Self {
            keys: (0..3).map(|i| hex::encode(z0_ledger::governance::dev_key(i).public_key())).collect(),
            threshold: 2,
            delay: z0_ledger::governance::DEV_DELAY,
        }
    }

    /// Whether any key is a deterministic dev key.
    pub fn uses_dev_keys(&self) -> bool {
        let dev = Self::dev().keys;
        self.keys.iter().any(|k| dev.iter().any(|d| d.eq_ignore_ascii_case(k.trim())))
    }
}

/// One entry of the protocol activation table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolActivation {
    pub version: u32,
    pub height: u64,
}

/// Protocol versions this z0d implements.
pub const SUPPORTED_PROTOCOL_VERSIONS: [u32; 1] = [1];

/// Domain of the genesis-bound validation tag (main and test).
pub const VALIDATION_TAG_DOMAIN: &[u8] = b"z0.validation-tag.v1";

/// The dev validation tag (dev networks keep it; docs/deployment.md section 7).
pub const DEV_VALIDATION_TAG: [u8; 32] = [0x30; 32];

/// Fields of the parameter files that name local paths, not consensus values.
const LOCAL_FIELDS: [&str; 2] = ["keys", "vk_path"];

/// Canonical JSON: object keys sorted at every level, no whitespace (independent of serde_json
/// features such as `preserve_order`).
fn canonical_json(v: &serde_json::Value, out: &mut String) {
    use serde_json::Value;
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String((*k).clone()).to_string());
                out.push(':');
                canonical_json(&m[*k], out);
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical_json(x, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

fn strip_local(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::Object(m) => {
            for f in LOCAL_FIELDS {
                m.remove(f);
            }
            m.values_mut().for_each(strip_local);
        }
        serde_json::Value::Array(a) => a.iter_mut().for_each(strip_local),
        _ => {}
    }
}

/// network.json `registry`: the rules of `z0_ledger::RegistryParams`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryPins {
    /// First block height that may carry registrations.
    pub activation_height: u64,
    /// Atoms burned per registered capability.
    pub burn: u64,
    /// Most registrations in one block (1..=32).
    pub max_per_block: u32,
}

impl RegistryPins {
    pub fn params(&self) -> z0_ledger::RegistryParams {
        z0_ledger::RegistryParams { activation_height: self.activation_height, burn: self.burn, max_per_block: self.max_per_block }
    }
}

/// network.json `free_registration`: the rules of `z0_ledger::freereg::FreeRegParams`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreeRegPins {
    /// First block height that may carry free registrations.
    pub activation_height: u64,
    /// Argon2id memory per evaluation, KiB.
    pub memory_kib: u32,
    /// The work value must be below this.
    pub target: u64,
}

impl FreeRegPins {
    pub fn params(&self) -> z0_ledger::freereg::FreeRegParams {
        z0_ledger::freereg::FreeRegParams { activation_height: self.activation_height, memory_kib: self.memory_kib, target: self.target }
    }
}

/// network.json `fee_floor`: the rules of `z0_ledger::FeeFloor`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeeFloorPins {
    /// Atoms per payment.
    pub base: u64,
    /// Atoms per input and per output.
    pub per_item: u64,
}

impl FeeFloorPins {
    pub fn params(&self) -> z0_ledger::FeeFloor {
        z0_ledger::FeeFloor { base: self.base, per_item: self.per_item }
    }
}

/// network.json `reward_accounts`: the rules of `z0_ledger::accounts::RewardAccountParams`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewardAccountPins {
    /// Blocks before a credit can be claimed.
    pub maturity_blocks: u64,
}

impl RewardAccountPins {
    pub fn params(&self) -> z0_ledger::accounts::RewardAccountParams {
        z0_ledger::accounts::RewardAccountParams { maturity_blocks: self.maturity_blocks }
    }
}

/// network.json `finality`: the consensus parameters of `z0_ledger::finality::FinalityParams`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalityPins {
    pub version: u32,
    /// The start of a key period in epoch 1 or later. On main and test it is the first epoch
    /// boundary: checkpoints then start when the stake floor is met, not at a height.
    pub activation_height: u64,
    /// N: a checkpoint every N blocks (default 10).
    #[serde(default = "default_checkpoint_interval")]
    pub checkpoint_interval: u64,
    /// K: session-key period in blocks (default 60 = one hour). A divisor of 1440 and a multiple
    /// of N. Registrations (one stake proof per bond and period) scale with 1440 / K per day.
    #[serde(default = "default_key_period")]
    pub key_period_blocks: u64,
    /// R: registrations for period q are accepted in the R periods before q. Absent = one
    /// epoch of periods (24 for K = 60), at least 1 + ceil(60 / K).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_lead_periods: Option<u64>,
    #[serde(default = "default_vote_delay")]
    pub vote_delay: u64,
    #[serde(default = "default_vote_window")]
    pub vote_window: u64,
    #[serde(default = "default_quorum_numerator")]
    pub quorum_numerator: u64,
    #[serde(default = "default_quorum_denominator")]
    pub quorum_denominator: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deactivation_height: Option<u64>,
    /// Stake floor `[num, den]`: checkpoints are justified only while the eligible stake is at
    /// least this share of the issued supply. Absent = no floor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_stake_share: Option<[u64; 2]>,
    /// The floor also needs this many eligible bonds. Absent = no count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_stake_bonds: Option<u64>,
    /// Registrations name their bond, and a proven double or surround vote forfeits it.
    /// Absent = false (the session key is ejected, the bond is untouched).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bond_forfeit: bool,
    /// First height of weekly session keys (the start of a week of 7 staking epochs). Absent =
    /// per-period keys only. Main and test use the compiled rule (`profile::weekly_from`) and
    /// leave it out; not part of the validation tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weekly_from: Option<u64>,
}

fn default_checkpoint_interval() -> u64 {
    10
}
fn default_key_period() -> u64 {
    z0_ledger::finality::DEFAULT_KEY_PERIOD_BLOCKS
}
fn default_vote_delay() -> u64 {
    1
}
fn default_vote_window() -> u64 {
    120
}
fn default_quorum_numerator() -> u64 {
    2
}
fn default_quorum_denominator() -> u64 {
    3
}

impl FinalityPins {
    /// The design defaults (N = 10, K = 60, d = 1, V = 120, 2/3) from `activation_height`.
    pub fn dev(activation_height: u64) -> Self {
        Self::from(z0_ledger::finality::FinalityParams::dev(activation_height))
    }

    pub fn params(&self) -> z0_ledger::finality::FinalityParams {
        z0_ledger::finality::FinalityParams {
            version: self.version,
            activation_height: self.activation_height,
            checkpoint_interval: self.checkpoint_interval,
            key_period_blocks: self.key_period_blocks,
            registration_lead_periods: self
                .registration_lead_periods
                .unwrap_or(z0_ledger::finality::default_registration_lead(self.key_period_blocks)),
            vote_delay: self.vote_delay,
            vote_window: self.vote_window,
            quorum_numerator: self.quorum_numerator,
            quorum_denominator: self.quorum_denominator,
            deactivation_height: self.deactivation_height,
            stake_floor_numerator: self.min_stake_share.map_or(0, |s| s[0]),
            stake_floor_denominator: self.min_stake_share.map_or(1, |s| s[1]),
            stake_floor_bonds: self.min_stake_bonds.unwrap_or(0),
            bond_forfeit: self.bond_forfeit,
            weekly_from: self.weekly_from,
        }
    }
}

impl From<z0_ledger::finality::FinalityParams> for FinalityPins {
    fn from(p: z0_ledger::finality::FinalityParams) -> Self {
        Self {
            version: p.version,
            activation_height: p.activation_height,
            checkpoint_interval: p.checkpoint_interval,
            key_period_blocks: p.key_period_blocks,
            registration_lead_periods: Some(p.registration_lead_periods),
            vote_delay: p.vote_delay,
            vote_window: p.vote_window,
            quorum_numerator: p.quorum_numerator,
            quorum_denominator: p.quorum_denominator,
            deactivation_height: p.deactivation_height,
            min_stake_share: (p.stake_floor_numerator != 0).then_some([p.stake_floor_numerator, p.stake_floor_denominator]),
            min_stake_bonds: (p.stake_floor_bonds != 0).then_some(p.stake_floor_bonds),
            bond_forfeit: p.bond_forfeit,
            weekly_from: p.weekly_from,
        }
    }
}

/// One payment proof suite beyond suite 1 (network.json `payment_suites`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentSuitePins {
    /// Suite id carried by `PaymentTx.proof_suite` (>= 2; 1 is `payments`).
    pub suite: u16,
    /// Human-readable name, e.g. `PA2-D2`.
    pub name: String,
    /// Verifier kind: `pa2-d2` (payment-air, d2 owner binding) or `pa2-v1` (payment-air, v1
    /// semantics), upstream backend, needs the `payment-air` feature; `pa2-d2-pqzk` /
    /// `pa2-v1-pqzk` the same circuits with zero-knowledge proofs, needs the `pqzk` feature.
    pub kind: String,
    /// Statement protocol version this suite verifies (default: the chain's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<u32>,
    /// First block height that may carry this suite.
    pub activation_height: u64,
    /// First block height that may no longer carry it (absent = no sunset).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sunset_height: Option<u64>,
    /// Key directory (relative paths are under the data directory): `manifest.txt` and one
    /// verifying key per shape.
    pub keys: String,
    /// Hex SHA3-512 of `manifest.txt` (128 hex chars).
    pub manifest_sha3_512: String,
    /// The proof parameter set the keys were made for: [`UPSTREAM_PARAMS_ID`] for `pa2-d2` /
    /// `pa2-v1`, [`PQZK_PARAMS_ID`] for `pa2-d2-pqzk` / `pa2-v1-pqzk`.
    pub params_id: String,
}

/// The proof parameter set of the upstream suites (stark-backend v2.1.0): 100-bit, NOT
/// zero-knowledge. Dev networks only.
pub const UPSTREAM_PARAMS_ID: &str = "upstream-100bit-ls20";

/// The proof parameter set of the zero-knowledge suites: payment-air / stake-air `pqzk` on the z0
/// fork (`zk` = PQ128 BabyBear^10 + hiding Merkle + masking, `shared-preprocessed`,
/// `compact-proof`, `packed-proof`), WHIR folding factor 2 (`-k2`), queries in the list-decoding
/// regime at multiplicity 4 (`-list4`). A `pqzk` z0d checks at start that its linked builds
/// report exactly this id.
pub const PQZK_PARAMS_ID: &str = "fork-pq128-zk-m5pre-k2-list4";

/// A payment suite kind, by its exact name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaymentKind {
    Pa2V1,
    Pa2D2,
    Pa2V1Pqzk,
    Pa2D2Pqzk,
    /// Circuit revision 2 (narrow sponge and digest-bytes AIRs), d2 binding.
    Pa2D2nPqzk,
    /// Circuit revision 2 with the Keccak-f instances proven by the Keccak GKR, d2 binding.
    Pa2D2gPqzk,
    /// The Keccak GKR circuit with one shared sponge for the wide rates and the ML-DSA and
    /// ML-KEM product AIRs in the row layout, rate 1/16 and folding factor 3, d2 binding.
    Pa2D2wPqzk,
}

impl PaymentKind {
    pub const ALL: [Self; 7] =
        [Self::Pa2V1, Self::Pa2D2, Self::Pa2V1Pqzk, Self::Pa2D2Pqzk, Self::Pa2D2nPqzk, Self::Pa2D2gPqzk, Self::Pa2D2wPqzk];

    pub fn parse(kind: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.name() == kind)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Pa2V1 => "pa2-v1",
            Self::Pa2D2 => "pa2-d2",
            Self::Pa2V1Pqzk => "pa2-v1-pqzk",
            Self::Pa2D2Pqzk => "pa2-d2-pqzk",
            Self::Pa2D2nPqzk => "pa2-d2n-pqzk",
            Self::Pa2D2gPqzk => "pa2-d2g-pqzk",
            Self::Pa2D2wPqzk => "pa2-d2w-pqzk",
        }
    }

    pub fn params_id(self) -> &'static str {
        match self {
            Self::Pa2V1 | Self::Pa2D2 => UPSTREAM_PARAMS_ID,
            Self::Pa2V1Pqzk | Self::Pa2D2Pqzk | Self::Pa2D2nPqzk | Self::Pa2D2gPqzk | Self::Pa2D2wPqzk => PQZK_PARAMS_ID,
        }
    }

    /// Whether the suite proves the d2 owner binding of version 3 addresses.
    pub fn d2_binding(self) -> bool {
        !matches!(self, Self::Pa2V1 | Self::Pa2V1Pqzk)
    }

    pub fn zero_knowledge(self) -> bool {
        self.params_id() == PQZK_PARAMS_ID
    }
}

/// The parameter set a payment suite kind needs (`None`: unknown kind).
pub fn payment_kind_params_id(kind: &str) -> Option<&'static str> {
    PaymentKind::parse(kind).map(PaymentKind::params_id)
}

/// A payment suite fork: `suite` is accepted from its `activation_height`, and suite `retires`
/// is refused from `retirement_height` on. Both suites prove the same owner binding, and the
/// overlap lasts at least one payment window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentSuiteFork {
    pub suite: PaymentSuitePins,
    pub retires: u16,
    /// Absent = the old suite is not retired yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retirement_height: Option<u64>,
}

impl PaymentSuitePins {
    /// Static checks (no file access): suite id, kind, window, digest format, parameter set.
    pub fn check(&self) -> Result<(), String> {
        let who = format!("payment_suites[suite {}]", self.suite);
        if self.suite < 2 {
            return Err(format!("{who}: suite ids below 2 are reserved (1 = `payments`)"));
        }
        if z0_ledger::aggregate::is_aggregated(self.suite) {
            return Err(format!("{who}: suite ids from {} on mark aggregated payments", z0_ledger::aggregate::AGGREGATED));
        }
        let Some(want_params) = payment_kind_params_id(&self.kind) else {
            return Err(format!("{who}: unknown kind `{}`", self.kind));
        };
        if self.sunset_height.is_some_and(|s| s <= self.activation_height) {
            return Err(format!("{who}: sunset_height must be above activation_height"));
        }
        let d = self.manifest_sha3_512.trim();
        if d.len() != 128 || !d.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("{who}: manifest_sha3_512 must be 128 hex characters"));
        }
        if self.params_id != want_params {
            return Err(format!("{who}: kind `{}` needs params_id `{want_params}`, not `{}`", self.kind, self.params_id));
        }
        Ok(())
    }
}

/// The merged-mining lock of a network (`z0_mining::anchor::AuxLock`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuxLockPins {
    pub height: u64,
    /// A seal may anchor on a Dogecoin co-child alone, under a parent of another chain.
    #[serde(default)]
    pub free_parents: bool,
}

impl AuxLockPins {
    pub fn rule(&self) -> z0_mining::anchor::AuxLock {
        z0_mining::anchor::AuxLock { height: self.height, free_parents: self.free_parents }
    }
}

/// The aggregation rules of a network: the root suite, its key package, its window and the
/// leaf suites its key covers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregationPins {
    pub root_suite: u16,
    pub name: String,
    pub kind: String,
    pub activation_height: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sunset_height: Option<u64>,
    pub max_root_proof_bytes: u64,
    /// Payment suites the root key verifies; each one's leaf key is its pinned manifest.
    pub leaves: Vec<u16>,
    /// Directory of the root key package; relative paths are under the data directory.
    pub keys: String,
    pub manifest_sha3_512: String,
}

impl AggregationPins {
    pub fn check(&self) -> Result<(), String> {
        let who = format!("aggregation[root suite {}]", self.root_suite);
        if self.root_suite < 2 || z0_ledger::aggregate::is_aggregated(self.root_suite) {
            return Err(format!("{who}: root suite ids are 2 to {}", z0_ledger::aggregate::AGGREGATED - 1));
        }
        if self.kind.trim().is_empty() || self.name.trim().is_empty() {
            return Err(format!("{who}: name and kind are required"));
        }
        if self.activation_height == 0 || self.sunset_height.is_some_and(|s| s <= self.activation_height) {
            return Err(format!("{who}: activation_height above 0 and below sunset_height"));
        }
        if self.max_root_proof_bytes == 0 || self.max_root_proof_bytes > z0_ledger::aggregate::MAX_ROOT_PROOF_BYTES as u64 {
            return Err(format!("{who}: max_root_proof_bytes must be 1 to {}", z0_ledger::aggregate::MAX_ROOT_PROOF_BYTES));
        }
        if self.leaves.is_empty() || self.leaves.iter().enumerate().any(|(i, l)| *l < 2 || self.leaves[..i].contains(l)) {
            return Err(format!("{who}: leaves must list payment suites from 2 on, each once"));
        }
        let d = self.manifest_sha3_512.trim();
        if d.len() != 128 || !d.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("{who}: manifest_sha3_512 must be 128 hex characters"));
        }
        Ok(())
    }
}

/// Pins of an OpenVM program (the old suite 1 verifiers). Parsed only so that a network.json
/// that still has them is refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentPins {
    /// Path of the app verifying key (`app.vk`); relative paths are under the data directory.
    pub vk_path: String,
    /// Hex SHA3-512 of the exact verifying-key bytes (128 hex chars).
    pub vk_sha3_512: String,
    /// Pinned program commit, hex `0x...` as in pinned_exe_commit.json (quotes optional).
    pub exe_commit: String,
}

impl NetworkParams {
    pub fn dev(genesis_time: u64) -> Self {
        Self {
            network: "z0-dev".into(),
            genesis_time,
            sha256d_target_bits: 236,
            qpow_target_bits: 236,
            scrypt_target_bits: Some(236),
            aux_chain_id: 0x7A30,
            // finality_depth (20) + payment_window (240) + proving time, with margin.
            anchor_window: 720,
            payment_window: 240,
            finality_depth: Some(20),
            development_capability: String::new(),
            payments: None,
            payment_suites: vec![],
            payment_forks: vec![],
            aggregation: None,
            aux_lock: None,
            state_commitments: None,
            parent_split: None,
            dev_stake_native: false,
            dev_long_claim_window: false,
            dev_duty_weighted_claims: false,
            staking_proofs: None,
            stake_suites: vec![],
            finality: None,
            anchoring: None,
            profile: None,
            note_version: None,
            registry: None,
            free_registration: None,
            fee_floor: None,
            reward_accounts: None,
            protocol: None,
            governance: None,
            initial_targets: None,
            asert_half_life: None,
            future_limit: None,
            family_min_spacing: None,
            quantus_rewards_preimage: None,
            aux_treasury_script: None,
        }
        .with_dev_development()
    }

    /// The payment suite forks in force: the profile's compiled table on main and test, else
    /// network.json's.
    pub fn payment_forks(&self) -> Result<Vec<PaymentSuiteFork>, String> {
        Ok(match crate::profile::Profile::of(self)? {
            p @ (crate::profile::Profile::Main | crate::profile::Profile::Test) => crate::profile::fork_pins(p),
            crate::profile::Profile::Dev => self.payment_forks.clone(),
        })
    }

    /// The free registration rule in force: the profile's compiled rule on main and test, else
    /// the file's.
    pub fn free_registration_pins(&self) -> Result<Option<FreeRegPins>, String> {
        Ok(match crate::profile::Profile::of(self)? {
            crate::profile::Profile::Main | crate::profile::Profile::Test => Some(crate::profile::rules::FREE_REGISTRATION),
            crate::profile::Profile::Dev => self.free_registration,
        })
    }

    /// The aggregation pins in force: the profile's compiled rule on main and test, else the
    /// file's.
    pub fn aggregation_pins(&self) -> Result<Option<AggregationPins>, String> {
        Ok(match crate::profile::Profile::of(self)? {
            p @ (crate::profile::Profile::Main | crate::profile::Profile::Test) => crate::profile::aggregation_pins(p),
            crate::profile::Profile::Dev => self.aggregation.clone(),
        })
    }

    /// The merged-mining lock in force: the profile's compiled rule on main and test, else the
    /// file's.
    pub fn aux_lock_pins(&self) -> Result<Option<AuxLockPins>, String> {
        Ok(match crate::profile::Profile::of(self)? {
            crate::profile::Profile::Main | crate::profile::Profile::Test => crate::profile::aux_lock_pins(),
            crate::profile::Profile::Dev => self.aux_lock,
        })
    }

    /// The finality rules in force: the file's, with the compiled weekly keys on main and test
    /// (`profile::weekly_from`).
    pub fn finality_params(&self) -> Result<Option<z0_ledger::finality::FinalityParams>, String> {
        let Some(f) = &self.finality else { return Ok(None) };
        let mut p = f.params();
        if let profile @ (crate::profile::Profile::Main | crate::profile::Profile::Test) = crate::profile::Profile::of(self)? {
            p.weekly_from = crate::profile::weekly_from(profile, self.emission());
        }
        Ok(Some(p))
    }

    /// The first height whose header commits to the chain state: the 2.0.0 fork height on
    /// main and test, else the file's.
    pub fn state_commit_height(&self) -> Result<Option<u64>, String> {
        Ok(match crate::profile::Profile::of(self)? {
            crate::profile::Profile::Main | crate::profile::Profile::Test => crate::profile::rules::WEEKLY_KEYS_FROM,
            crate::profile::Profile::Dev => self.state_commitments,
        })
    }

    /// The parent reward split in force: the profile's compiled height on main and test,
    /// else the file's.
    pub fn parent_split_height(&self) -> Result<Option<u64>, String> {
        Ok(match crate::profile::Profile::of(self)? {
            crate::profile::Profile::Main | crate::profile::Profile::Test => crate::profile::rules::PARENT_SPLIT_HEIGHT,
            crate::profile::Profile::Dev => self.parent_split,
        })
    }

    /// The first height a payment suite fork, the merged-mining lock, the state
    /// commitments or the parent split change the rules at; a release older than that
    /// rule may have stored blocks from there on that it refuses.
    pub fn first_fork_height(&self) -> Result<Option<u64>, String> {
        let forks = self.payment_forks()?.into_iter().map(|f| f.suite.activation_height);
        Ok(forks.chain(self.aux_lock_pins()?.map(|l| l.height)).chain(self.state_commit_height()?).chain(self.parent_split_height()?).min())
    }

    /// `payment_suites` with every fork applied: each new suite added, each retired suite's
    /// sunset moved to its retirement height.
    pub fn effective_payment_suites(&self) -> Result<Vec<PaymentSuitePins>, String> {
        let mut out = self.payment_suites.clone();
        for f in self.payment_forks()? {
            let s = &f.suite;
            let who = format!("payment_forks[suite {}]", s.suite);
            s.check()?;
            if s.activation_height == 0 || s.sunset_height.is_some() {
                return Err(format!("{who}: a new suite activates at a height above 0 and has no sunset"));
            }
            if out.iter().any(|o| o.suite == s.suite) {
                return Err(format!("{who}: suite id already in use"));
            }
            let old = out.iter_mut().find(|o| o.suite == f.retires).ok_or_else(|| format!("{who}: retires suite {}, which is not configured", f.retires))?;
            if old.activation_height >= s.activation_height {
                return Err(format!("{who}: activates before the suite it retires"));
            }
            let (a, b) = (PaymentKind::parse(&old.kind), PaymentKind::parse(&s.kind));
            if a.map(PaymentKind::d2_binding) != b.map(PaymentKind::d2_binding) {
                return Err(format!("{who}: kind `{}` proves another owner binding than `{}`", s.kind, old.kind));
            }
            if let Some(r) = f.retirement_height {
                let floor = s.activation_height.saturating_add(self.payment_window.max(1));
                if r < floor {
                    return Err(format!("{who}: retirement_height must be at least {floor} (activation plus the payment window)"));
                }
                old.sunset_height = Some(old.sunset_height.map_or(r, |x| x.min(r)));
            }
            out.push(s.clone());
        }
        Ok(out)
    }

    /// The emission profile (`crate::profile::emission`): dev unless `profile` says otherwise.
    pub fn emission(&self) -> &'static z0_ledger::z0_core::EmissionParams {
        crate::profile::emission(self)
    }

    /// Emission v2 recipients (launch reserve, founder 1, founder 2) as capability bytes for
    /// this chain; `None` on dev networks.
    pub fn v2_capabilities(&self) -> Result<Option<(Vec<u8>, [Vec<u8>; 2])>, String> {
        let Some(p) = &self.profile else { return Ok(None) };
        let chain_id = self.chain().chain_id;
        let decode = |what: &str, hex_cap: &str| -> Result<Vec<u8>, String> {
            let b = hex::decode(hex_cap).map_err(|_| format!("profile.{what} is not a hex capability"))?;
            z0_relation::RecipientCapability::from_bytes(&b, chain_id).map_err(|e| format!("profile.{what}: {e:?}"))?;
            Ok(b)
        };
        Ok(Some((decode("launch_reserve", &p.launch_reserve)?, [decode("founders[0]", &p.founders[0])?, decode("founders[1]", &p.founders[1])?])))
    }

    /// DEV ONLY: fill the development capability with the deterministic dev one for this
    /// network (its keys are public; `profile::check` refuses it on main and test). It has the
    /// network's note version, so call this again after changing `note_version`.
    pub fn with_dev_development(mut self) -> Self {
        self.development_capability = hex::encode(dev_capability_for(self.chain().chain_id, "development", self.note_version()));
        self
    }

    /// The chain's note version: 2 unless network.json says 3.
    pub fn note_version(&self) -> u16 {
        self.note_version.unwrap_or(z0_relation::RECIPIENT_NOTE_VERSION)
    }

    pub fn development_capability_bytes(&self) -> Result<Vec<u8>, String> {
        let b = hex::decode(&self.development_capability).map_err(|_| "development_capability is not a hex capability".to_string())?;
        z0_relation::RecipientCapability::from_bytes(&b, self.chain().chain_id).map_err(|e| format!("bad development_capability: {e:?}"))?;
        Ok(b)
    }

    /// True for networks named `z0-dev...`, where payout names map to deterministic dev
    /// capabilities and native staking may be switched on. Never true on main or test.
    pub fn is_dev(&self) -> bool {
        self.network.starts_with("z0-dev")
    }

    /// Load the parameters of the data directory `dir`, or create `network.json` with dev
    /// values on first start.
    pub fn load_or_create(dir: &Path, now: u64) -> std::io::Result<Self> {
        Self::load_or_create_with(dir, Self::dev(now))
    }

    /// The parameters stored in `dir`, if any: `genesis.json` (main and test, written by
    /// `z0d genesis`) or `network.json` (dev). A directory holds one of them; the file must
    /// hold the profile it is for.
    pub fn load(dir: &Path) -> std::io::Result<Option<Self>> {
        use crate::profile::{Profile, GENESIS_FILE, NETWORK_FILE};
        let (genesis, network) = (dir.join(GENESIS_FILE), dir.join(NETWORK_FILE));
        let bad = |msg: String| std::io::Error::new(std::io::ErrorKind::InvalidData, msg);
        let path = match (genesis.exists(), network.exists()) {
            (true, true) => return Err(bad(format!("{} holds both {GENESIS_FILE} and {NETWORK_FILE}; a data directory holds one network", dir.display()))),
            (true, false) => genesis,
            (false, true) => network,
            (false, false) => return Ok(None),
        };
        let p: Self = serde_json::from_slice(&std::fs::read(&path)?).map_err(|e| bad(format!("{}: {e}", path.display())))?;
        let profile = Profile::of(&p).map_err(|e| bad(format!("{}: {e}", path.display())))?;
        if path.file_name().and_then(|n| n.to_str()) != Some(profile.file()) {
            return Err(bad(format!("{}: a {} network is stored in {}", path.display(), profile.name(), profile.file())));
        }
        Ok(Some(p))
    }

    /// Load the stored parameters, or store `initial` on first start (existing files win).
    /// The node itself only ever creates dev parameters this way; `genesis.json` comes from
    /// `z0d genesis`.
    pub fn load_or_create_with(dir: &Path, initial: Self) -> std::io::Result<Self> {
        if let Some(p) = Self::load(dir)? {
            return Ok(p);
        }
        let p = initial;
        let file = crate::profile::Profile::of(&p).map_err(std::io::Error::other)?.file();
        std::fs::write(dir.join(file), serde_json::to_vec_pretty(&p).map_err(std::io::Error::other)?)?;
        Ok(p)
    }

    pub fn work(&self) -> WorkParams {
        // Exact initial targets when set (checked at load: `check`), else 2^bits.
        let exact = |pick: fn(&InitialTargets) -> Option<&String>, bits: u32| {
            self.initial_targets.as_ref().and_then(pick).and_then(|t| target_from_hex(t).ok()).unwrap_or_else(|| U320::pow2(bits))
        };
        WorkParams {
            genesis_time: self.genesis_time,
            families: vec![
                FamilyParams {
                    family: ProofFamily::Sha256dAuxPow,
                    initial_target: exact(|t| Some(&t.sha256d), self.sha256d_target_bits),
                    easiest_target: U320::pow2(255),
                },
                FamilyParams {
                    family: ProofFamily::QuantusQpow,
                    initial_target: exact(|t| Some(&t.qpow), self.qpow_target_bits),
                    easiest_target: U320::pow2(255),
                },
            ]
            .into_iter()
            .chain(self.scrypt_target_bits.map(|bits| FamilyParams {
                family: ProofFamily::ScryptAuxPow,
                initial_target: exact(|t| t.scrypt.as_ref(), bits),
                easiest_target: U320::pow2(255),
            }))
            .collect(),
            half_life: self.asert_half_life.unwrap_or(z0_mining::work::HALF_LIFE),
            future_limit: self.future_limit.unwrap_or(z0_mining::work::FUTURE_LIMIT),
            family_min_spacing: self.family_min_spacing.unwrap_or(0),
            rules_v2_height: match self.profile.as_ref().map(|p| p.name.as_str()) {
                Some("main" | "test") => crate::profile::rules::DIFFICULTY_RULES_V2_HEIGHT,
                _ => 0,
            },
            treasury_end_height: match self.profile.as_ref().map(|p| p.name.as_str()) {
                Some("main" | "test") => self.emission().founder_reward_blocks + 1,
                _ => 0,
            },
            parent_split_height: self.parent_split_height().ok().flatten().unwrap_or(0),
            tie_rank_height: match self.profile.as_ref().map(|p| p.name.as_str()) {
                Some("main" | "test") => crate::profile::rules::TIE_RANK_HEIGHT,
                _ => self.parent_split_height().ok().flatten().unwrap_or(0),
            },
            aux_chain_id: self.aux_chain_id,
            // 60 s on dev rules; 30 s (90 s per family) on mainnet rules.
            block_spacing: self.emission().block_target_seconds,
            // Main and test: the genesis values or nothing. An unset treasury (empty script)
            // fails `WorkParams::validate`, so no chain is built from it; `profile::check` has
            // already refused such a genesis.json, with the reason, at start.
            treasury: self.treasury().unwrap_or_else(|_| unset_treasury()),
        }
    }

    /// The network-wide treasury rule (`z0_mining::treasury`). Main and test: exactly the
    /// genesis values (`aux_treasury_script`, `quantus_rewards_preimage`), 100% to the treasury
    /// with no reduced share (SOAP), never a dev value. Dev networks: the dev
    /// placeholders, replaced by the genesis values that are present.
    pub fn treasury(&self) -> Result<TreasuryParams, String> {
        let dev = TreasuryParams::dev();
        let launch = matches!(self.profile.as_ref().map(|p| p.name.as_str()), Some("main" | "test"));
        let preimage = match &self.quantus_rewards_preimage {
            Some(h) => hex::decode(h.trim())
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or_else(|| format!("quantus_rewards_preimage `{h}` is not 32 bytes of hex"))?,
            None if launch => return Err("quantus_rewards_preimage (the Quantus treasury inner hash) is required".into()),
            None => dev.quantus_rewards_preimage,
        };
        let script = match &self.aux_treasury_script {
            Some(h) => aux_treasury_script(h)?,
            None if launch => {
                return Err("aux_treasury_script (the owner's SHA256d and Scrypt parent treasury) is required: a launch input, `z0d genesis --aux-treasury`".into())
            }
            None => dev.sha256d_script.clone(),
        };
        if !launch {
            return Ok(TreasuryParams { sha256d_script: script, quantus_rewards_preimage: preimage, ..dev });
        }
        if script == dev.sha256d_script {
            return Err("aux_treasury_script is the dev placeholder; supply the owner's script".into());
        }
        if preimage == dev.quantus_rewards_preimage {
            return Err("quantus_rewards_preimage is the dev placeholder".into());
        }
        let t = TreasuryParams { sha256d_script: script, sha256d_default_ppm: z0_mining::treasury::PPM, sha256d_reduced: vec![], quantus_rewards_preimage: preimage };
        t.validate().map_err(str::to_string)?;
        Ok(t)
    }

    pub fn chain(&self) -> ChainParams {
        let mut chain_id = [0u8; 32];
        let name = self.network.as_bytes();
        chain_id[..name.len().min(32)].copy_from_slice(&name[..name.len().min(32)]);
        ChainParams {
            chain_id,
            protocol_version: self.protocol_version_at(0),
            validation_tag: self.validation_tag(),
            anchor_window: self.anchor_window,
            payment_window: self.payment_window,
        }
    }

    /// The validation tag every payment and stake statement binds. Main and test: genesis
    /// bound, SHA3-256 over [`VALIDATION_TAG_DOMAIN`] and the canonical JSON of the genesis
    /// parameters without local paths and without the activation table, so proofs of one
    /// genesis never verify on another network of the same name. Dev: [`DEV_VALIDATION_TAG`].
    pub fn validation_tag(&self) -> [u8; 32] {
        use sha3::{Digest, Sha3_256};
        if !matches!(self.profile.as_ref().map(|p| p.name.as_str()), Some("main" | "test")) {
            return DEV_VALIDATION_TAG;
        }
        let mut v = serde_json::to_value(self).expect("parameters serialize");
        strip_local(&mut v);
        if let serde_json::Value::Object(m) = &mut v {
            m.remove("protocol");
            m.remove("payment_forks");
            m.remove("aggregation");
            m.remove("aux_lock");
            m.remove("state_commitments");
            if let Some(serde_json::Value::Object(f)) = m.get_mut("finality") {
                f.remove("weekly_from");
            }
            m.remove("parent_split");
        }
        let mut text = String::new();
        canonical_json(&v, &mut text);
        let mut h = Sha3_256::new();
        h.update(VALIDATION_TAG_DOMAIN);
        h.update(text.as_bytes());
        h.finalize().into()
    }

    /// The protocol activation table in force: the profile's compiled one on main and test,
    /// else network.json's, else version 1 from genesis.
    pub fn protocol_activations(&self) -> Vec<ProtocolActivation> {
        match self.profile.as_ref().map(|p| p.name.as_str()) {
            Some("main" | "test") => crate::profile::rules::PROTOCOL_ACTIVATIONS.to_vec(),
            _ => self.protocol.clone().unwrap_or_else(|| vec![ProtocolActivation { version: 1, height: 0 }]),
        }
    }

    /// The protocol version of blocks at `height`.
    pub fn protocol_version_at(&self, height: u64) -> u32 {
        self.protocol_activations().iter().rev().find(|a| a.height <= height).map_or(1, |a| a.version)
    }

    /// The activation table must start with version 1 at height 0, rise strictly in both
    /// version and height, and name only versions this z0d implements. Main and test may not
    /// carry their own table.
    pub fn check_protocol(&self) -> Result<(), String> {
        let main_or_test = matches!(self.profile.as_ref().map(|p| p.name.as_str()), Some("main" | "test"));
        if main_or_test && self.protocol.is_some() {
            return Err("protocol: main and test use the activation table compiled into z0d; remove `protocol`".into());
        }
        let t = self.protocol_activations();
        if t.first() != Some(&ProtocolActivation { version: 1, height: 0 }) {
            return Err("protocol: the table must start with version 1 at height 0".into());
        }
        if t.windows(2).any(|w| w[1].version <= w[0].version || w[1].height <= w[0].height) {
            return Err("protocol: versions and heights must rise strictly".into());
        }
        if let Some(a) = t.iter().find(|a| !SUPPORTED_PROTOCOL_VERSIONS.contains(&a.version)) {
            return Err(format!(
                "protocol version {} activates at height {}, and this z0d implements only {:?}: install a release that implements it",
                a.version, a.height, SUPPORTED_PROTOCOL_VERSIONS
            ));
        }
        Ok(())
    }
}

/// A treasury no block can satisfy: an empty script fails `TreasuryParams::validate`, so
/// `Chain::new` refuses work parameters that carry it.
fn unset_treasury() -> TreasuryParams {
    TreasuryParams { sha256d_script: vec![], sha256d_default_ppm: z0_mining::treasury::PPM, sha256d_reduced: vec![], quantus_rewards_preimage: [0; 32] }
}

/// A network-wide AuxPoW treasury script from hex: a standard output script (P2PKH, P2SH,
/// P2WPKH, P2WSH or P2TR) whose hash or key is not one repeated byte (placeholders such as the
/// dev `7a..7a` and all zeros), and not the eCash miner fund.
pub fn aux_treasury_script(text: &str) -> Result<Vec<u8>, String> {
    let s = hex::decode(text.trim()).map_err(|_| format!("aux_treasury_script `{text}` is not hex"))?;
    let body = match s.as_slice() {
        [0x76, 0xa9, 0x14, h @ .., 0x88, 0xac] if h.len() == 20 => h,
        [0xa9, 0x14, h @ .., 0x87] if h.len() == 20 => h,
        [0x00, 0x14, h @ ..] if h.len() == 20 => h,
        [0x00, 0x20, h @ ..] if h.len() == 32 => h,
        [0x51, 0x20, h @ ..] if h.len() == 32 => h,
        _ => return Err(format!("aux_treasury_script `{text}` is not a P2PKH, P2SH, P2WPKH, P2WSH or P2TR output script")),
    };
    if body.iter().all(|b| *b == body[0]) {
        return Err(format!("aux_treasury_script `{text}` is a placeholder (its hash is one repeated byte)"));
    }
    if s == z0_mining::treasury::ECASH_MINER_FUND_SCRIPT {
        return Err("aux_treasury_script is the eCash miner fund, not a treasury".into());
    }
    Ok(s)
}

/// DEV ONLY: a deterministic recipient capability derived from a public `label`.
/// Anyone can derive its keys, so funds sent to it are not private or safe.
pub fn dev_capability(chain_id: [u8; 32], label: &str) -> Vec<u8> {
    dev_capability_for(chain_id, label, z0_relation::RECIPIENT_NOTE_VERSION)
}

/// DEV ONLY: as `dev_capability`, as a capability of `note_version` (2 or 3) from the same
/// public keys. The version 3 one binds the owner key as `SHA3-512(pk)`.
pub fn dev_capability_for(chain_id: [u8; 32], label: &str, note_version: u16) -> Vec<u8> {
    use sha3::{Digest, Sha3_512};
    use zeroize::Zeroizing;
    let seed = |part: &[u8]| -> [u8; 64] {
        let mut h = Sha3_512::new();
        h.update(b"z0.node.dev-capability.v1");
        h.update(chain_id);
        h.update(label.as_bytes());
        h.update(part);
        h.finalize().into()
    };
    let auth = seed(b"authorization");
    let owner = z0_crypto::AuthorizationKey::from_backup_seed(Zeroizing::new(auth[..32].try_into().unwrap())).expect("dev authorization key");
    let kem = z0_crypto::RecipientKey::from_backup_seed(Zeroizing::new(seed(b"recipient"))).expect("dev recipient key");
    let nf = seed(b"nullifier");
    let secret = z0_relation::NullifierSecret::from_bytes(nf[..32].try_into().unwrap());
    if note_version == z0_relation::TAGGED_NOTE_VERSION {
        let binding = z0_relation::key_binding(&owner.public_key()).expect("dev owner key binding");
        return z0_relation::RecipientCapability::new_v3(chain_id, binding, &kem.public_key(), &secret).expect("dev capability").to_bytes();
    }
    z0_relation::RecipientCapability::new(chain_id, &owner.public_key(), &kem.public_key(), &secret).expect("dev capability").to_bytes()
}
