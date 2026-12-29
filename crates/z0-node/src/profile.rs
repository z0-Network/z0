//! Network profiles (docs/deployment.md section 1.1).
//!
//! A profile is the rule set a network runs:
//!
//! | | consensus values from | emission | blocks | anchoring | proof suites |
//! |---|---|---|---|---|---|
//! | `Main` (`z0-main`) | `genesis.json`, written by `z0d genesis --network main` and checked against the profile at every start | v2 | 30 s, 90 s per family | DigiByte, Dogecoin and Quantus required from genesis | PA2 / SA2 only: the PA2-MAIN / SA2-MAIN packages, pinned in [`rules`] |
//! | `Test` (`z0-test`) | `genesis.json` (`z0d genesis --network test`), same check | v2, rewards mature in a day | same | same | the PA2-TEST / SA2-TEST packages, pinned in [`rules`] |
//! | `Dev` | `network.json` (created with dev defaults on first start, or written by the devnet kit) | dev | 60 s | optional | anything |
//! | `Dev` with mainnet rules | `network.json` with a `profile` block (`z0d genesis --network dev`) | v2 | 30 s, 90 s per family | required from genesis | PA2 / SA2 only: the PA2-MAIN / SA2-MAIN packages, pinned in [`rules`] |
//!
//! Every network with mainnet rules has note version 3 (version 3 capabilities, tagged
//! subaddresses, burns) and the address registry from genesis ([`rules::NOTE_VERSION`],
//! [`rules::REGISTRY`]); its reward recipients are version 3 capabilities and its key packages
//! the note version 3 ones. A dev network with dev rules keeps note version 2 unless its
//! network.json says otherwise.
//!
//! **Test** runs main's rules with a one-day reward maturity, one-epoch staking activation and
//! unbond lag (`EmissionParams::test`), and its own key packages for that maturity.
//!
//! **Main** is the default network. Its genesis values (launch reserve, founders, development
//! fund, genesis time, initial targets, anchor checkpoints, suite key pins) are chosen once by
//! `z0d genesis --network main`, which writes `genesis.json`. Every node of the network holds
//! the identical file. [`check`] runs at every start: every value a profile fixes must be the
//! profile's, and nothing a dev network may do is accepted. The node never creates or edits
//! `genesis.json`. Initialising main again from block 0 is a new `z0d genesis` run with the
//! same binaries.
//!
//! **Dev** networks are for development and tests. Without a `profile` block they run the dev
//! rules (60 s blocks, the period-table emission, optional anchoring, any proof suite, payout
//! names). With a `profile` block named `dev` they run mainnet rules under a `z0-dev...` name,
//! and may list dev options, each a deviation from main that is recorded in the file (so every
//! node agrees) and printed at start:
//!
//! * `regtest-parents`: any valid anchoring registry (regtest parents, test treasuries, unset
//!   checkpoints) instead of the approved set.
//! * `no-quantus-anchor`: QPoW seals need no Quantus anchor (`anchoring.dev_qpow_unanchored`).
//! * `no-proof-suites`: no payment or stake suites (payments and stakes are refused).
//! * `native-stake`: allows `dev_stake_native` (NOT private: stakers reveal their witnesses),
//!   run with the profile's relation parameters.
//! * `upstream-suites`: the payment and stake suites are the upstream (100-bit, NOT
//!   zero-knowledge) builds, kinds `pa2-v1` / `pa2-d2` and `sa2-v1`, instead of main's
//!   zero-knowledge kinds. Main and test accept only the zero-knowledge suites.
//!
//! A dev network with mainnet rules also starts checkpoint finality at the first epoch
//! boundary instead of main's first eligible epoch, so finality can be tested within days.

use serde::{Deserialize, Serialize};
use z0_ledger::finality::FinalityParams;
use z0_ledger::z0_core::EmissionParams;

use crate::anchoring::{approved_registry, ID_DGB, ID_DOGE, ID_LTC, ID_QTC};
use crate::params::{FinalityPins, NetworkParams};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Main,
    Test,
    Dev,
}

/// The options a dev network with mainnet rules may list.
pub const DEV_OPTIONS: [&str; 5] = ["regtest-parents", "no-quantus-anchor", "no-proof-suites", "native-stake", "upstream-suites"];

/// Main and test parameters: written by `z0d genesis`, never by the node.
pub const GENESIS_FILE: &str = "genesis.json";
/// Dev parameters: created with dev defaults on first start, or written by the devnet kit.
pub const NETWORK_FILE: &str = "network.json";

/// The `profile` block of genesis.json (main, test) or of a dev network.json with mainnet
/// rules. Absent = a dev network with dev rules.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfilePins {
    /// `main`, `test` or `dev`.
    pub name: String,
    /// Hex `RecipientCapability` of the launch reserve (the genesis premine).
    pub launch_reserve: String,
    /// Hex `RecipientCapability` of founder 1 and founder 2.
    pub founders: [String; 2],
    /// Dev options (dev only; see the module docs).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dev_options: Vec<String>,
}

/// Seed nodes, pinned to their identities: the desktop wallet's built-in node starts from them,
/// and a z0d whose identity is one of them acts as a seed (`crate::seeding`).
pub const SEED_NODES: &[&str] = &[
    "seed1.z0.network:9931#046abab4f4ff9fd8d494b9a8edee4dae69d51da753406020c064d5b470fcfe43",
    "seed2.z0.network:9931#45afacfa78de89d4cdebde41898beedc074e0b4a9027f25534728162dac4ef08",
    "seed3.z0.network:9931#4e7e82b8f015d75876fedfc2a20dbac540831b00aadfde2646dfce06d9504bad",
];

impl Profile {
    pub fn parse(name: &str) -> Result<Self, String> {
        match name {
            "main" => Ok(Self::Main),
            "test" => Ok(Self::Test),
            "dev" => Ok(Self::Dev),
            _ => Err(format!("unknown network `{name}` (main, test or dev)")),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Main => "main",
            Self::Test => "test",
            Self::Dev => "dev",
        }
    }

    /// The profile of loaded parameters.
    pub fn of(params: &NetworkParams) -> Result<Self, String> {
        match &params.profile {
            Some(p) => Self::parse(&p.name),
            None => Ok(Self::Dev),
        }
    }

    /// The file that holds this profile's parameters in the data directory.
    pub fn file(self) -> &'static str {
        match self {
            Self::Main | Self::Test => GENESIS_FILE,
            Self::Dev => NETWORK_FILE,
        }
    }

    /// The network name (chain id) of main and test; the default name of a dev network.
    pub fn default_network(self) -> &'static str {
        match self {
            Self::Main => "z0-main",
            Self::Test => "z0-test",
            Self::Dev => "z0-dev",
        }
    }

    /// The network's seed nodes, pinned to their identities. The test network has the first two.
    pub fn seed_nodes(self) -> &'static [&'static str] {
        match self {
            Self::Main => SEED_NODES,
            Self::Test => &SEED_NODES[..2],
            Self::Dev => &[],
        }
    }

    /// Default (node RPC, P2P) ports (docs/deployment.md section 1.1).
    pub fn default_ports(self) -> (u16, u16) {
        match self {
            Self::Main => (9930, 9931),
            Self::Test => (19930, 19931),
            Self::Dev => (29930, 29931),
        }
    }

    /// The merged-mining slot id of the profile. A dev network without a `profile` block may
    /// set any id in network.json.
    pub fn aux_chain_id(self) -> u32 {
        match self {
            Self::Main => 0x7A30,
            Self::Test => 0x7A31,
            Self::Dev => 0x7A32,
        }
    }
}

/// Consensus size limits: the profile's on networks with mainnet rules (main, test, dev with a
/// `profile` block); none beyond the fixed caps on a dev network with dev rules.
pub fn block_limits(params: &NetworkParams) -> z0_ledger::BlockLimits {
    if !mainnet_rules(params) {
        return z0_ledger::BlockLimits::legacy_dev();
    }
    z0_ledger::BlockLimits {
        max_block_bytes: Some(rules::MAX_BLOCK_BYTES),
        payment_proof_bytes: vec![(rules::PAYMENT_SUITE.0, rules::PAYMENT_PROOF_BYTES)],
        stake_proof_bytes: vec![(rules::STAKE_SUITE.0, rules::STAKE_PROOF_BYTES)],
    }
}

/// The largest payment and stake proofs pooled and relayed with mainnet rules
/// (`rules::RELAY_PAYMENT_PROOF_BYTES`, `rules::RELAY_STAKE_PROOF_BYTES`); `None` on dev rules.
pub fn relay_proof_limits(params: &NetworkParams) -> Option<(usize, usize)> {
    mainnet_rules(params).then_some((rules::RELAY_PAYMENT_PROOF_BYTES, rules::RELAY_STAKE_PROOF_BYTES))
}

/// Whether the network runs mainnet rules (emission v2, 30 s, anchoring, PA2 / SA2 only):
/// main, test, and a dev network with a `profile` block.
pub fn mainnet_rules(params: &NetworkParams) -> bool {
    params.profile.is_some()
}

/// The emission of a network: v2 with mainnet rules, the dev schedule otherwise.
pub fn emission(params: &NetworkParams) -> &'static EmissionParams {
    match params.profile.as_ref().map(|p| p.name.as_str()) {
        Some("test") => EmissionParams::test(),
        Some(_) => EmissionParams::main(),
        None if params.dev_duty_weighted_claims => EmissionParams::dev_upgrade_rehearsal(),
        None if params.dev_long_claim_window => EmissionParams::dev_long_claim_window(),
        None => EmissionParams::dev(),
    }
}

/// Whether a dev network lists dev option `name`.
pub fn dev_option(params: &NetworkParams, name: &str) -> bool {
    params.profile.as_ref().is_some_and(|p| p.name == "dev" && p.dev_options.iter().any(|s| s == name))
}

/// Mainnet-rules consensus values that are not genesis values.
pub mod rules {
    /// Depth of the anchor rule and of the reorg alarm: 20 blocks, 10 minutes at 30 s. Not
    /// finality: only a final stake checkpoint is.
    pub const FINALITY_DEPTH: u64 = 20;
    /// A stake checkpoint every 5 blocks: a block is final 6 to 10 blocks after it.
    pub const CHECKPOINT_INTERVAL: u64 = 5;
    /// Checkpoints are justified only while a tenth of the issued supply is eligible stake
    /// (main and test).
    pub const MIN_STAKE_SHARE: [u64; 2] = [1, 10];
    /// ... and only while at least this many bonds are eligible.
    pub const MIN_STAKE_BONDS: u64 = 16;
    /// Payment reference window: 4 hours at 30 s.
    pub const PAYMENT_WINDOW: u64 = 480;
    /// Anchor window: 12 hours at 30 s; covers depth + payment window + proving time.
    pub const ANCHOR_WINDOW: u64 = 1440;
    /// Session-key period without the compressed PQ+ZK stake suite (docs/finality.md
    /// section 2): 360 blocks.
    pub const KEY_PERIOD_BLOCKS: u64 = 360;
    /// The 2.0.0 network upgrade on main and test (a multiple of a week, 20,160 blocks): suite
    /// 4, state commitments, and the first weekly key registrations. Those keys vote from the
    /// week after ([`super::weekly_from`]); nothing changes below this height.
    pub const WEEKLY_KEYS_FROM: Option<u64> = Some(40_320);
    /// Default initial targets of `z0d genesis` on dev networks (2^bits).
    pub const DEFAULT_TARGET_BITS: u32 = 236;
    /// Launch hashrate per family in H/s (sha256d, qpow, scrypt): four times the rate measured on
    /// the test network in December 2026 (26 TH/s, about 175 MH/s, 281 MH/s). Main and test
    /// genesis set each family's first target from it (one block per 90 s at that rate);
    /// `z0d genesis --initial-hashrate` overrides a family.
    pub const LAUNCH_HASHRATE: [f64; 3] = [104e12, 700e6, 1.124e9];
    /// Each family's block time with all three mining: 30 s blocks x 3 families.
    pub const FAMILY_SPACING_SECONDS: u64 = 90;
    /// ASERT half-life: 10 minutes (`z0_mining::work::MAINNET_HALF_LIFE`).
    pub const ASERT_HALF_LIFE: u64 = z0_mining::work::MAINNET_HALF_LIFE;
    /// Header times at most 5 minutes ahead of local UTC (`z0_mining::work::MAINNET_FUTURE_LIMIT`).
    pub const FUTURE_LIMIT: u64 = z0_mining::work::MAINNET_FUTURE_LIMIT;
    /// Blocks of one family at least 45 s apart by header time with all three mining
    /// (`z0_mining::work::MAINNET_FAMILY_MIN_SPACING`).
    pub const FAMILY_MIN_SPACING: u64 = z0_mining::work::MAINNET_FAMILY_MIN_SPACING;
    /// The payment suite of mainnet rules: the dedicated payment circuit (payment-air, PA2) with
    /// zero-knowledge proofs and the d2 owner-key binding. `pa2-v1-pqzk` is the fallback if the
    /// d2 binding is withdrawn: change this kind and the package.
    /// Suite id 1 is the OpenVM verifier of dev builds; it is never registered here.
    pub const PAYMENT_SUITE: (u16, &str) = (2, "pa2-d2-pqzk");
    /// Consensus block byte limit (encoded block body). 32 MiB: the p2p message cap of main and
    /// test is this plus 16 MiB (`p2p::message_cap`), so a full block always propagates. It holds 12 to 17
    /// payment proofs of the launch format (1.9 to 2.8 MB each).
    pub const MAX_BLOCK_BYTES: usize = 32 << 20;
    /// Largest proof per suite in bytes (payment suite 2 and stake suite 2): above the measured
    /// PQZK sizes, below the block limit. Lower these once compression (M5) is the shipped form.
    pub const PAYMENT_PROOF_BYTES: usize = 28 << 20;
    pub const STAKE_PROOF_BYTES: usize = 28 << 20;
    /// Largest payment and stake proof a node pools and relays (policy, not validity): a
    /// margin above the proofs wallets make, payments up to 1.7 MB, stake about 4 MB.
    pub const RELAY_PAYMENT_PROOF_BYTES: usize = 4 << 20;
    pub const RELAY_STAKE_PROOF_BYTES: usize = 12 << 20;
    /// First height of the second difficulty rules on main and test
    /// (`z0_mining::work::WorkParams::rules_v2_height`): from the genesis on the public
    /// mainnet; on the one-day pre-mainnet chain, which started under the first rules, at the
    /// height announced with release 0.1.0-premainnet.3.
    #[cfg(not(feature = "one-day"))]
    pub const DIFFICULTY_RULES_V2_HEIGHT: u64 = 0;
    #[cfg(feature = "one-day")]
    pub const DIFFICULTY_RULES_V2_HEIGHT: u64 = 1_200;
    /// Protocol activation table of main and test: version 1 from genesis. A release that
    /// implements a new version appends `(version, height)` here.
    pub const PROTOCOL_ACTIVATIONS: [crate::params::ProtocolActivation; 1] = [crate::params::ProtocolActivation { version: 1, height: 0 }];
    /// The stake suite of mainnet rules: the dedicated stake circuits (stake-air, SA2) with
    /// zero-knowledge proofs and the `sa2-main` manifest of note version 3 (`params 2880 20160
    /// 3`, `binding d2`: bond creation proves the d2 owner binding of its input notes).
    pub const STAKE_SUITE: (u16, &str) = (2, "sa2-pqzk");
    /// The note version of mainnet rules (main, test, dev with a `profile` block): version 3
    /// capabilities (`z0.relation.recipient-capability.v3`), openings with the 4-byte subaddress
    /// tag, statements with an attachment (burns, address registrations). Every reward
    /// recipient (launch reserve, founders, development fund, miners) is a version 3
    /// capability, and both key packages are the note version 3 ones.
    pub const NOTE_VERSION: u16 = z0_relation::TAGGED_NOTE_VERSION;
    /// Registry burn per registration: 0.01 Z0 (docs/short-addresses.md, Q3).
    pub const REGISTRY_BURN: u64 = z0_ledger::z0_core::ATOMIC_UNITS_PER_Z0 / 100;
    /// Fee floor of payments under mainnet rules: 0.001 Z0 per payment and 0.001 Z0 per input
    /// and per output, burned (`z0_ledger::FeeFloor`), from genesis. Provisional numbers.
    pub const FEE_FLOOR: z0_ledger::FeeFloor = z0_ledger::FeeFloor { base: 100_000, per_item: 100_000 };
    /// [`FEE_FLOOR`] as network.json carries it.
    pub const FEE_FLOOR_PINS: crate::params::FeeFloorPins = crate::params::FeeFloorPins { base: FEE_FLOOR.base, per_item: FEE_FLOOR.per_item };
    /// Reward accounts under mainnet rules (`z0_ledger::accounts`), from genesis: a credit is
    /// claimable after the profile's reward maturity (20,160 blocks on main, 2,880 on test).
    pub const fn reward_accounts(emission: &super::EmissionParams) -> z0_ledger::accounts::RewardAccountParams {
        z0_ledger::accounts::RewardAccountParams { maturity_blocks: emission.reward_maturity_blocks }
    }
    /// [`reward_accounts`] as genesis.json carries it.
    pub const fn reward_account_pins(emission: &super::EmissionParams) -> crate::params::RewardAccountPins {
        crate::params::RewardAccountPins { maturity_blocks: reward_accounts(emission).maturity_blocks }
    }
    /// The address registry of mainnet rules (docs/short-addresses.md): open from genesis,
    /// [`REGISTRY_BURN`] burned per registered capability, at most 32 registrations per block.
    pub const REGISTRY: crate::params::RegistryPins = crate::params::RegistryPins { activation_height: 0, burn: REGISTRY_BURN, max_per_block: z0_ledger::MAX_BLOCK_REGISTRATIONS as u32 };
    /// The proof parameter set of mainnet rules: PQ128, zero-knowledge (the z0 fork).
    pub const PARAMS_ID: &str = crate::params::PQZK_PARAMS_ID;
    /// The upstream suites a dev network with the `upstream-suites` option uses instead (100-bit,
    /// NOT zero-knowledge).
    pub const UPSTREAM_PAYMENT_KINDS: [&str; 2] = ["pa2-v1", "pa2-d2"];
    pub const UPSTREAM_STAKE_KIND: &str = "sa2-v1";

    /// A suite key package: its name, its directory under the node's data directory, and the
    /// SHA3-512 of its `manifest.txt` (the network.json pin).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SuitePackage {
        pub name: &'static str,
        pub keys: &'static str,
        pub manifest_sha3_512: &'static str,
    }

    // The suite packages of main and test: the ONLY place their pins are written (a re-export,
    // for example after a rename of the circuit domain strings, changes these lines;
    // scripts/repin-pa2.sh and scripts/repin-sa2.sh write them).
    /// PA2-MAIN: payment-air PA2 circuits for note version 3 (418-byte openings with the
    /// subaddress tag) in the d2 key mode with the zero-knowledge engine (kind `pa2-d2-pqzk`,
    /// params `fork-pq128-zk-m5pre-k2-list4`), reward maturity 20,160 (manifest `maturity 20160`, `note 3`),
    /// shapes 1x1 1x2 2x1 2x2 3x2 4x2 6x2 8x2. Export (payment-air `pqzk/` build): `export_keys d2
    /// <dir> --maturity 20160 --note 3 <shapes>`.
    #[cfg(not(feature = "one-day"))]
    pub const PA2_MAIN: SuitePackage = SuitePackage {
        name: "PA2-MAIN",
        keys: "payment-suites/pa2-main",
        manifest_sha3_512: "cfd0fffd44e4d2f136d1d36201a1200897271910459dccfad99b6615a25bd8836b605fa63c55a5dc7a9d7809f0c933033102426b1f251b49af09331e66eb8b30",
    };
    /// SA2-MAIN: stake-air keys with the zero-knowledge engine (kind `sa2-pqzk`) for note version
    /// 3 with relation parameters 2880 / 20,160 and the d2 owner binding of bond inputs (manifest
    /// `params 2880 20160 3`, `binding d2`), programs attest, exit, create1, create2, unbond. Export
    /// (stake-air `pqzk/` build): `export_keys --params 2880,20160 --note 3 --d2` with the
    /// version 3 fixtures (`bench/fixtures/note3/{attest,exit,d2-create1,d2-create2,unbond}.bin`).
    #[cfg(not(feature = "one-day"))]
    pub const SA2_MAIN: SuitePackage = SuitePackage {
        name: "SA2-MAIN",
        keys: "stake-suites/sa2-main",
        manifest_sha3_512: "8fcec3fa9ddf7405830c09839090ad1c9b5f8e53771babb88ce1c8b6e55cc9ffab57213a4ca009cc63e9fc602d1f4087b3ad74db5d2e32b1238b2040e259a9c5",
    };
    /// PA2-TEST: the PA2-MAIN circuits and shapes with test's reward maturity 2,880 (manifest
    /// `maturity 2880`, `note 3`). Export: `export_keys d2 <dir> --maturity 2880 --note 3 <shapes>`.
    pub const PA2_TEST: SuitePackage = SuitePackage {
        name: "PA2-TEST",
        keys: "payment-suites/pa2-test",
        manifest_sha3_512: "13edc05d2aa7e2a273176bfccb3b329d36c920d7af585e359a0118831eb401709121dc60739fa737b2dc2dc5d62213150acd71257d3afa54b9040272975c9f2c",
    };
    /// SA2-TEST: the SA2-MAIN programs with test's relation parameters 2880 / 2,880 (manifest
    /// `params 2880 2880 3`, `binding d2`). Export: `export_keys --params 2880,2880 --note 3 --d2`
    /// with the SA2-MAIN fixtures.
    pub const SA2_TEST: SuitePackage = SuitePackage {
        name: "SA2-TEST",
        keys: "stake-suites/sa2-test",
        manifest_sha3_512: "91a5416812957cd6fdab03beae67a78605927cd72ff46c9a8095b11d27eb0fd4c1bfb48a4908e8954ee6dfa3d3c65b199961ea0d04d666dcdf3cf5de05f2f3eb",
    };
    /// One-day build: main takes the PA2-TEST and SA2-TEST packages under the main names.
    #[cfg(feature = "one-day")]
    pub const PA2_MAIN: SuitePackage = SuitePackage { name: "PA2-MAIN", keys: "payment-suites/pa2-main", manifest_sha3_512: PA2_TEST.manifest_sha3_512 };
    #[cfg(feature = "one-day")]
    pub const SA2_MAIN: SuitePackage = SuitePackage { name: "SA2-MAIN", keys: "stake-suites/sa2-main", manifest_sha3_512: SA2_TEST.manifest_sha3_512 };

    /// An epoch root key package (`epoch_verifier`): its name, its directory under the node's
    /// data directory, and the SHA3-512 of its `manifest.txt`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct RootKeyPackage {
        pub name: &'static str,
        pub keys: &'static str,
        pub manifest_sha3_512: &'static str,
    }

    /// ER1-MAIN: the epoch root key package of main (`z0_recursion::epoch::EPOCH_KEYS_MAIN`,
    /// over the PA2-MAIN, PA2-MAIN-D2G and SA2-MAIN keys). A node without it in its data
    /// directory syncs without roots. Test and the one-day build have other suite keys and no
    /// package yet.
    #[cfg(not(feature = "one-day"))]
    pub const ER_MAIN: Option<RootKeyPackage> = Some(RootKeyPackage {
        name: "ER1-MAIN",
        keys: "epoch-roots/er1-main",
        manifest_sha3_512: "6643659541ed15c4d8c5470504dfa981a9f4d5ac716319e58cacf1797faa775646c4840979f2a00583bd86adf38f2a567637daf2d3c8d51cd9d03998670bed5b",
    });
    #[cfg(feature = "one-day")]
    pub const ER_MAIN: Option<RootKeyPackage> = None;
    pub const ER_TEST: Option<RootKeyPackage> = None;

    /// PA2-D2G: the key package of the fork suite (kind `pa2-d2g-pqzk`, circuit revision 2 with
    /// the Keccak GKR) for main: the PA2-MAIN shapes, reward maturity 20,160, note version 3.
    /// Export: `export_keys d2g <dir> --maturity 20160 --note 3 <shapes>`.
    #[cfg(not(feature = "one-day"))]
    pub const PA2_MAIN_D2G: SuitePackage = SuitePackage {
        name: "PA2-MAIN-D2G",
        keys: "payment-suites/pa2-main-d2g",
        manifest_sha3_512: "b66c0545fb780e2fe11591637a9004897988528acfa95c27344b10ed79723d879493cee6353d8836f687209fae0f002a1807f89ed3c348579a66aa96784f0e12",
    };
    /// PA2-TEST-D2G: the same shapes with test's reward maturity 2,880.
    pub const PA2_TEST_D2G: SuitePackage = SuitePackage {
        name: "PA2-TEST-D2G",
        keys: "payment-suites/pa2-test-d2g",
        manifest_sha3_512: "3b4bbf9da58423e033f403f8dd4fe27bdbc618f9a6f0c6306688d3c61ba1f4563d4d6af491441db275abb7f230512480e3a6c1220a9bda41022ac4e122c4f3d3",
    };
    /// One-day build: main takes the PA2-TEST-D2G package under the main names.
    #[cfg(feature = "one-day")]
    pub const PA2_MAIN_D2G: SuitePackage = SuitePackage { name: "PA2-MAIN-D2G", keys: "payment-suites/pa2-main-d2g", manifest_sha3_512: PA2_TEST_D2G.manifest_sha3_512 };

    /// PA2-MAIN-D2G8: suite 3's circuit and parameters (kind `pa2-d2g-pqzk`) with the batch
    /// shapes 1x4, 1x8 and 2x8 next to suite 3's shapes, so one payment pays up to seven
    /// recipients. The keys of the shapes suite 3 has are suite 3's keys. Export:
    /// `export_keys d2g <dir> --maturity 20160 --note 3 <suite 3 shapes> 1x4 1x8 2x8`.
    #[cfg(not(feature = "one-day"))]
    pub const PA2_MAIN_D2G8: SuitePackage = SuitePackage {
        name: "PA2-MAIN-D2G8",
        keys: "payment-suites/pa2-main-d2g8",
        manifest_sha3_512: "12c2e6ce44f630bc9367920361593954935af496298529771fe3fd6c1516b85d7003245e942753f6f356f9a79e123510a4384645d9cf8d0259760ff9e8e185db",
    };
    /// PA2-TEST-D2G8: the same shapes with test's reward maturity 2,880.
    pub const PA2_TEST_D2G8: SuitePackage = SuitePackage {
        name: "PA2-TEST-D2G8",
        keys: "payment-suites/pa2-test-d2g8",
        manifest_sha3_512: "21b0d5637e2bb601d770830488c23fb1942c86e6d7676dd3d4350f91a8dc60507533136d1bdcf2e369f07f5fd983da868ba981311bc8dff987ee8acbe974a68a",
    };
    /// One-day build: main takes the PA2-TEST-D2G8 package under the main names.
    #[cfg(feature = "one-day")]
    pub const PA2_MAIN_D2G8: SuitePackage = SuitePackage { name: "PA2-MAIN-D2G8", keys: "payment-suites/pa2-main-d2g8", manifest_sha3_512: PA2_TEST_D2G8.manifest_sha3_512 };

    /// PA2-MAIN-D2W: the suite 4 shapes on the circuit of kind `pa2-d2w-pqzk` (one sponge for
    /// the wide rates, the ML-DSA and ML-KEM product AIRs in the row layout) with rate 1/16 and
    /// folding factor 3 at stacked height 2^19. Export:
    /// `export_keys d2w <dir> --maturity 20160 --note 3 <suite 4 shapes, each @19>`.
    #[cfg(not(feature = "one-day"))]
    pub const PA2_MAIN_D2W: SuitePackage = SuitePackage {
        name: "PA2-MAIN-D2W",
        keys: "payment-suites/pa2-main-d2w",
        manifest_sha3_512: "f55e033526f3d5b5b84a471d112c928f753d1aebfe17848620d46b28517de493b08ed2455bbad70167f14d9f4a9d4dbaa2a95bdec8ef43edb3eb3bd8a2243574",
    };
    /// PA2-TEST-D2W: the same shapes with test's reward maturity 2,880.
    pub const PA2_TEST_D2W: SuitePackage = SuitePackage {
        name: "PA2-TEST-D2W",
        keys: "payment-suites/pa2-test-d2w",
        manifest_sha3_512: "2a4a016cec46d4bd0660f50290a2420260d907430a171e5a7e912cedc05f7bb4243e08c558ce64231ff2097f7c6450d2e77067319d690836c80f8344ded03338",
    };
    /// One-day build: main takes the PA2-TEST-D2W package under the main names.
    #[cfg(feature = "one-day")]
    pub const PA2_MAIN_D2W: SuitePackage = SuitePackage { name: "PA2-MAIN-D2W", keys: "payment-suites/pa2-main-d2w", manifest_sha3_512: PA2_TEST_D2W.manifest_sha3_512 };

    /// A payment suite fork of main and test: the new suite, its key packages, its activation
    /// height and the retirement height of the suite it replaces. A release that ships a fork
    /// appends it to [`PAYMENT_FORKS`] with heights above the tip at release time.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct PaymentForkRule {
        pub suite: u16,
        pub kind: &'static str,
        pub main: SuitePackage,
        pub test: SuitePackage,
        pub activation_height: u64,
        pub retires: u16,
        pub retirement_height: Option<u64>,
    }

    impl PaymentForkRule {
        /// The fork to suite 3, `pa2-d2g-pqzk`, replacing suite 2: the only values left to choose
        /// are the heights.
        pub const fn d2g(activation_height: u64, retirement_height: Option<u64>) -> Self {
            Self { suite: 3, kind: "pa2-d2g-pqzk", main: PA2_MAIN_D2G, test: PA2_TEST_D2G, activation_height, retires: 2, retirement_height }
        }

        /// The fork to suite 4: suite 3's circuit with the batch shapes (PA2-MAIN-D2G8),
        /// replacing suite 3.
        pub const fn batch(activation_height: u64, retirement_height: Option<u64>) -> Self {
            Self { suite: 4, kind: "pa2-d2g-pqzk", main: PA2_MAIN_D2G8, test: PA2_TEST_D2G8, activation_height, retires: 3, retirement_height }
        }

        /// The fork to suite 5: the suite 4 shapes on the row layout circuit (PA2-MAIN-D2W),
        /// replacing suite 4.
        pub const fn rows(activation_height: u64, retirement_height: Option<u64>) -> Self {
            Self { suite: 5, kind: "pa2-d2w-pqzk", main: PA2_MAIN_D2W, test: PA2_TEST_D2W, activation_height, retires: 4, retirement_height }
        }
    }

    /// Payment suite forks of main and test: suite 3 from [`FORK_HEIGHT`], suite 2 retired one
    /// payment window later; suite 4 from the height of release 2.0.0 ([`WEEKLY_KEYS_FROM`]),
    /// suite 3 retired one payment window after it; suite 5 from the rules of the 2027 upgrade
    /// ([`ROWS_HEIGHT`]), suite 4 retired one payment window after it.
    pub const PAYMENT_FORKS: &[PaymentForkRule] = match WEEKLY_KEYS_FROM {
        Some(h) => &[
            PaymentForkRule::d2g(FORK_HEIGHT, Some(FORK_HEIGHT + PAYMENT_WINDOW)),
            PaymentForkRule::batch(h, Some(h + PAYMENT_WINDOW)),
            PaymentForkRule::rows(ROWS_HEIGHT, Some(ROWS_HEIGHT + ROWS_OVERLAP)),
        ],
        None => &[PaymentForkRule::d2g(FORK_HEIGHT, Some(FORK_HEIGHT + PAYMENT_WINDOW))],
    };

    /// The height of the hard fork: the payment suite fork (suite 3 accepted from here, suite 2
    /// retired one payment window later) and the merged-mining lock start together.
    pub const FORK_HEIGHT: u64 = 18_750;

    /// First height of payment suite 5: the rules height of the 2027 upgrade.
    pub const ROWS_HEIGHT: u64 = z0_ledger::z0_core::RULES_HEIGHT;
    /// First height of free address registration: the rules height of the 2027 upgrade.
    pub const FREE_REG_HEIGHT: u64 = z0_ledger::z0_core::RULES_HEIGHT;
    /// Free address registration (docs/short-addresses.md): Argon2id with 16 MiB, about 3,000
    /// evaluations per registration (under a minute on a computer, a few minutes on a phone).
    pub const FREE_REGISTRATION: crate::params::FreeRegPins = crate::params::FreeRegPins { activation_height: FREE_REG_HEIGHT, memory_kib: 16 * 1024, target: u64::MAX / 3_000 };
    /// Blocks suite 4 stays accepted after suite 5 starts: seven days, so a wallet or exchange
    /// that updates late still pays.
    pub const ROWS_OVERLAP: u64 = 20_160;

    /// The aggregation rule of main and test: the root suite, its key packages, its
    /// activation height and size cap, and the leaf suites the root key covers.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct AggregationRule {
        pub root_suite: u16,
        pub kind: &'static str,
        pub main: SuitePackage,
        pub test: SuitePackage,
        pub activation_height: u64,
        pub max_root_proof_bytes: u64,
        pub leaves: &'static [u16],
    }

    /// Aggregation on main and test: not scheduled yet.
    pub const AGGREGATION: Option<AggregationRule> = None;

    /// The merged-mining lock of main and test (`z0_mining::anchor::AuxLock`): from this height
    /// a Dogecoin block mined in z0's merged-mining tree is declared as a co-child (or its slot
    /// shown vacant), so every anchor chain a seal mines pays its treasury. It starts with the
    /// payment fork, at [`FORK_HEIGHT`].
    pub const AUX_LOCK_HEIGHT: Option<u64> = Some(FORK_HEIGHT);
    /// With the lock, whether a seal may anchor on a Dogecoin co-child alone under a parent of
    /// a chain outside the registry (whose reward is the miner's). Off: a co-child needs a
    /// parent anchor, and z0 with Dogecoin alone mines Dogecoin as the parent.
    pub const AUX_LOCK_FREE_PARENTS: bool = false;

    /// The parent reward split of main and test (`z0_mining::treasury::split_miner_ppm`):
    /// from this height the parent miners keep a share that rises every quarter, and equal
    /// QPoW tips go to the newer Quantus parent (`z0_mining::headers::tie_rank`). It is the
    /// upgrade height of the emission reset, so both change together.
    pub const SPLIT_HEIGHT: u64 = z0_ledger::z0_core::UPGRADE_HEIGHT;
    pub const PARENT_SPLIT_HEIGHT: Option<u64> = Some(SPLIT_HEIGHT);
    /// Fork-choice tie rank for QPoW tips (`z0_mining::headers::tie_rank`).
    pub const TIE_RANK_HEIGHT: u64 = z0_ledger::z0_core::RULES_HEIGHT;
    const _: () = assert!(matches!(WEEKLY_KEYS_FROM, Some(h) if h + 7 * 2880 == z0_ledger::z0_core::RULES_HEIGHT), "weekly keys start with the 2027 rules");

    /// No entry of [`PAYMENT_FORKS`] activates or retires a suite at or below this height:
    /// history below it was validated under the old suites and has to replay unchanged.
    /// Every entry of [`PAYMENT_FORKS`], those already live included, activates and retires
    /// its suites above this height, and so do [`AUX_LOCK_HEIGHT`] and the aggregation rule
    /// (`check_fork_table`, from `check` at start). So it stays below the first fork:
    /// the history under it was validated under the launch suite and has to replay unchanged.
    pub const FORK_FLOOR: u64 = 12_800;

    /// What is not final about the proofs of this build. Printed by z0d at start.
    pub const PROOF_NOTICE: &str =
        "proofs are zero-knowledge, PQ128 (fork-pq128-zk-m5pre-k2-list4) under the list-decoding bound of BCHKS25, not yet refereed, about 117 bits under refereed bounds, 1.4 to 1.6 MB each (suite 4), 1.0 to 1.4 MB from block 60,480 (suite 5), not aggregated";
}

/// The pinned payment and stake packages of main ([`rules::PA2_MAIN`], [`rules::SA2_MAIN`]) and
/// of test ([`rules::PA2_TEST`], [`rules::SA2_TEST`]). `None` for dev networks.
pub fn suite_packages(profile: Profile) -> Option<(rules::SuitePackage, rules::SuitePackage)> {
    match profile {
        Profile::Main => Some((rules::PA2_MAIN, rules::SA2_MAIN)),
        Profile::Test => Some((rules::PA2_TEST, rules::SA2_TEST)),
        Profile::Dev => None,
    }
}

/// The payment and stake suite pins of main and test: suite 2 from genesis with the profile's
/// packages ([`suite_packages`]). `keys` are the default key directories (operator-local;
/// genesis.json may move them). `None` for other profiles.
pub fn main_suites(profile: Profile) -> Option<(crate::params::PaymentSuitePins, crate::stake_suites::StakeSuitePins)> {
    let (pa, sa) = suite_packages(profile)?;
    Some((
        crate::params::PaymentSuitePins {
            suite: rules::PAYMENT_SUITE.0,
            name: pa.name.into(),
            kind: rules::PAYMENT_SUITE.1.into(),
            protocol_version: None,
            activation_height: 0,
            sunset_height: None,
            keys: pa.keys.into(),
            manifest_sha3_512: pa.manifest_sha3_512.into(),
            params_id: rules::PARAMS_ID.into(),
        },
        crate::stake_suites::StakeSuitePins {
            suite: rules::STAKE_SUITE.0,
            name: sa.name.into(),
            kind: rules::STAKE_SUITE.1.into(),
            protocol_version: None,
            activation_height: 0,
            sunset_height: None,
            keys: sa.keys.into(),
            manifest_sha3_512: sa.manifest_sha3_512.into(),
            params_id: rules::PARAMS_ID.into(),
        },
    ))
}

/// The compiled payment suite forks of main or test as fork pins (none for dev networks).
pub fn fork_pins(profile: Profile) -> Vec<crate::params::PaymentSuiteFork> {
    fork_pins_of(profile, rules::PAYMENT_FORKS)
}

/// The compiled merged-mining lock of main and test.
pub fn aux_lock_pins() -> Option<crate::params::AuxLockPins> {
    rules::AUX_LOCK_HEIGHT.map(|height| crate::params::AuxLockPins { height, free_parents: rules::AUX_LOCK_FREE_PARENTS })
}

/// The compiled aggregation rule of main or test as pins (none for dev networks).
pub fn aggregation_pins(profile: Profile) -> Option<crate::params::AggregationPins> {
    aggregation_pins_of(profile, rules::AGGREGATION.as_ref()?)
}

fn aggregation_pins_of(profile: Profile, a: &rules::AggregationRule) -> Option<crate::params::AggregationPins> {
    let package = match profile {
        Profile::Main => a.main,
        Profile::Test => a.test,
        Profile::Dev => return None,
    };
    Some(crate::params::AggregationPins {
        root_suite: a.root_suite,
        name: package.name.into(),
        kind: a.kind.into(),
        activation_height: a.activation_height,
        sunset_height: None,
        max_root_proof_bytes: a.max_root_proof_bytes,
        leaves: a.leaves.to_vec(),
        keys: package.keys.into(),
        manifest_sha3_512: package.manifest_sha3_512.into(),
    })
}

/// The startup checks of a fork table against the suites of main or test, and the floor:
/// every activation and retirement above `floor`.
pub fn check_fork_table(profile: Profile, table: &[rules::PaymentForkRule], floor: u64) -> Result<(), String> {
    let (pins, _) = main_suites(profile).ok_or("fork tables exist for main and test only")?;
    let mut p = NetworkParams::dev(0);
    (p.payment_suites, p.payment_window) = (vec![pins], rules::PAYMENT_WINDOW);
    p.payment_forks = fork_pins_of(profile, table);
    p.effective_payment_suites()?;
    for f in table {
        if f.activation_height <= floor || f.retirement_height.is_some_and(|r| r <= floor) {
            return Err(format!("payment fork of suite {}: heights must be above {floor}", f.suite));
        }
        if crate::params::PaymentKind::parse(f.kind).is_none() {
            return Err(format!("payment fork of suite {}: unknown kind `{}`", f.suite, f.kind));
        }
    }
    Ok(())
}

fn fork_pins_of(profile: Profile, table: &[rules::PaymentForkRule]) -> Vec<crate::params::PaymentSuiteFork> {
    table
        .iter()
        .filter_map(|f| {
            let package = match profile {
                Profile::Main => f.main,
                Profile::Test => f.test,
                Profile::Dev => return None,
            };
            Some(crate::params::PaymentSuiteFork {
                suite: crate::params::PaymentSuitePins {
                    suite: f.suite,
                    name: package.name.into(),
                    kind: f.kind.into(),
                    protocol_version: None,
                    activation_height: f.activation_height,
                    sunset_height: None,
                    keys: package.keys.into(),
                    manifest_sha3_512: package.manifest_sha3_512.into(),
                    params_id: crate::params::payment_kind_params_id(f.kind).unwrap_or_default().into(),
                },
                retires: f.retires,
                retirement_height: f.retirement_height,
            })
        })
        .collect()
}

/// Checkpoint finality (K = 360, N = 5, 2/3).
///
/// The rules apply from the first epoch boundary the rules allow (2,880 on main and test) on
/// every profile, with no later start height. On main and test a key period justifies a
/// checkpoint only when its registration epoch has the stake floor: eligible stake of at least
/// a tenth of the issued supply and at least [`rules::MIN_STAKE_BONDS`] bonds. Until then, and
/// whenever the stake drops below the floor, the chain runs on most work alone. The rule does not
/// depend on the reward maturity: bonds of launch reserve coins count as soon as they are
/// active, bonds of mined coins once those mature.
///
/// Bond forfeiture (`bond_forfeit`) is off on every profile: registrations stay unlinkable and
/// a proven double or surround vote ejects the session key only. The bond keeps its coins and
/// registers a new key for the next period.
pub fn finality(profile: Profile, emission: &EmissionParams) -> FinalityPins {
    let epoch = emission.staking_epoch_blocks;
    let step = lcm(lcm(epoch, z0_ledger::stake::EPOCH_BLOCKS), rules::CHECKPOINT_INTERVAL);
    let mut p = FinalityParams::dev(lcm(step, rules::KEY_PERIOD_BLOCKS));
    p.checkpoint_interval = rules::CHECKPOINT_INTERVAL;
    p.key_period_blocks = rules::KEY_PERIOD_BLOCKS;
    p.registration_lead_periods = z0_ledger::finality::default_registration_lead_for(rules::KEY_PERIOD_BLOCKS, epoch);
    if profile != Profile::Dev {
        [p.stake_floor_numerator, p.stake_floor_denominator] = rules::MIN_STAKE_SHARE;
        p.stake_floor_bonds = rules::MIN_STAKE_BONDS;
    }
    FinalityPins::from(p)
}

/// First height of weekly keys on main and test: one week after [`rules::WEEKLY_KEYS_FROM`],
/// so that their registrations, mined in the week before, start with the upgrade. A compiled
/// rule like the payment forks: not in genesis.json and not part of the validation tag.
pub fn weekly_from(profile: Profile, emission: &EmissionParams) -> Option<u64> {
    let week = z0_ledger::finality::WEEK_EPOCHS * emission.staking_epoch_blocks;
    match profile {
        Profile::Main | Profile::Test => rules::WEEKLY_KEYS_FROM.map(|h| h + week),
        Profile::Dev => None,
    }
}

fn lcm(a: u64, b: u64) -> u64 {
    let (mut x, mut y) = (a, b);
    while y != 0 {
        (x, y) = (y, x % y);
    }
    a / x * b
}

/// Labels of the deterministic dev capabilities `z0d genesis --network dev` fills in.
const DEV_CAPABILITY_LABELS: [&str; 3] = ["development", "dev-founder-1", "dev-founder-2"];

/// Check loaded parameters against their profile. Run at every start.
///
/// * Dev without a `profile` block: only that the name is not main's or test's.
/// * Main, test, and dev with mainnet rules: every consensus value the profile fixes must be
///   exactly the profile's; genesis values (name, time, targets, capabilities, anchor
///   checkpoints, suite key pins) must be present and well formed. Main and test accept no
///   dev option, no deterministic dev capability, no unset checkpoint and only the approved
///   anchor set with the owner's treasuries.
///
/// Returns the notices to print (dev options).
pub fn check(params: &NetworkParams) -> Result<Vec<String>, String> {
    let profile = Profile::of(params)?;
    let Some(pins) = params.profile.as_ref() else {
        if [Profile::Main, Profile::Test].iter().any(|p| params.network == p.default_network()) {
            return Err(format!(
                "{NETWORK_FILE}: the name {} is reserved; main and test are created with `z0d genesis --network main|test` ({GENESIS_FILE})",
                params.network
            ));
        }
        return Ok(vec![]);
    };
    let who = format!("{} (profile {})", profile.file(), profile.name());
    let fail = |msg: String| Err(format!("{who}: {msg}"));
    let dev = profile == Profile::Dev;
    let mut notices = Vec::new();
    // Name and chain id.
    if dev {
        let n = &params.network;
        if !n.starts_with("z0-dev") || n.len() > 32 {
            return fail(format!("a dev network is named z0-dev[...] (at most 32 bytes), not `{n}`"));
        }
    } else if params.network != profile.default_network() {
        return fail(format!("the network name must be {}", profile.default_network()));
    }
    // Governance: main and test need the owner's keys and the one-week delay.
    match &params.governance {
        None if !dev => return fail("governance (the owner key set) is required".into()),
        None => {}
        Some(g) => {
            if let Err(e) = g.params() {
                return fail(e);
            }
            if !dev && g.delay != z0_ledger::governance::MAINNET_DELAY {
                return fail(format!("governance delay must be {}", z0_ledger::governance::MAINNET_DELAY));
            }
            if !dev && g.uses_dev_keys() {
                return fail("governance uses a deterministic dev key".into());
            }
        }
    }
    for s in &pins.dev_options {
        if !dev {
            return fail(format!("dev option `{s}` exists only on dev networks"));
        }
        if !DEV_OPTIONS.contains(&s.as_str()) {
            return fail(format!("unknown dev option `{s}` ({})", DEV_OPTIONS.join(", ")));
        }
        notices.push(format!("DEV OPTION `{s}`: this network deviates from mainnet rules here (docs/deployment.md, Dev networks)"));
    }
    // Note version 3 and the address registry.
    if params.note_version != Some(rules::NOTE_VERSION) {
        return fail(format!("note_version must be {}", rules::NOTE_VERSION));
    }
    if params.registry != Some(rules::REGISTRY) {
        return fail(format!("registry must be the profile's: {}", serde_json::to_string(&rules::REGISTRY).unwrap_or_default()));
    }
    // The fee floor and reward accounts: the profile's on main and test, any or none on dev.
    if !dev && params.fee_floor != Some(rules::FEE_FLOOR_PINS) {
        return fail(format!("fee_floor must be the profile's: {}", serde_json::to_string(&rules::FEE_FLOOR_PINS).unwrap_or_default()));
    }
    let accounts = rules::reward_account_pins(emission(params));
    if !dev && params.reward_accounts != Some(accounts) {
        return fail(format!("reward_accounts must be the profile's: {}", serde_json::to_string(&accounts).unwrap_or_default()));
    }
    // Capabilities (development, premine, founders) for this chain, of its note version.
    let development = params.development_capability_bytes()?;
    let Some((reserve, founders)) = params.v2_capabilities()? else {
        return fail("the launch reserve and founders are missing".into());
    };
    let chain_id = params.chain().chain_id;
    for (what, cap) in [("development_capability", &development), ("launch_reserve", &reserve), ("founders[0]", &founders[0]), ("founders[1]", &founders[1])] {
        if let Err(e) = capability_of_version(cap, chain_id, rules::NOTE_VERSION) {
            return fail(format!("{what}: {e}"));
        }
        if !dev {
            // Anyone can derive the keys of a deterministic dev capability.
            for label in DEV_CAPABILITY_LABELS {
                if *cap == crate::params::dev_capability(chain_id, label) || *cap == crate::params::dev_capability_for(chain_id, label, rules::NOTE_VERSION) {
                    return fail(format!("{what} is the deterministic dev capability `{label}`, whose keys are public; supply a wallet's capability"));
                }
            }
        }
    }
    // Work: three families, 30 s, the profile's merged-mining id, the 1 h ASERT half-life, the
    // 5 min future limit and the 30 s family minimum spacing.
    if params.scrypt_target_bits.is_none() {
        return fail("three proof families (sha256d, qpow, scrypt) are required".into());
    }
    if !dev && params.asert_half_life != Some(rules::ASERT_HALF_LIFE) {
        return fail(format!("asert_half_life must be {}", rules::ASERT_HALF_LIFE));
    }
    if !dev && params.future_limit != Some(rules::FUTURE_LIMIT) {
        return fail(format!("future_limit must be {}", rules::FUTURE_LIMIT));
    }
    if !dev && params.family_min_spacing != Some(rules::FAMILY_MIN_SPACING) {
        return fail(format!("family_min_spacing must be {}", rules::FAMILY_MIN_SPACING));
    }
    if !dev && params.quantus_rewards_preimage.as_deref() != Some(crate::anchoring::QTC_TREASURY_INNER_HASH) {
        return fail(format!("quantus_rewards_preimage must be the treasury inner hash {}", crate::anchoring::QTC_TREASURY_INNER_HASH));
    }
    // The network-wide AuxPoW treasury: main and test take the owner's script from
    // genesis.json and never a dev placeholder; a missing or placeholder value stops the node.
    if let Err(e) = params.treasury() {
        return fail(e);
    }
    // Initial targets: main and test start from the measured hashrate of each family, never
    // from the 2^bits default.
    if !dev && params.initial_targets.is_none() {
        return fail("initial_targets is required: `z0d genesis` writes them from rules::LAUNCH_HASHRATE or --initial-hashrate".into());
    }
    if let Some(t) = &params.initial_targets {
        if t.scrypt.is_none() {
            return fail("initial_targets needs all three families".into());
        }
        for x in [Some(&t.sha256d), Some(&t.qpow), t.scrypt.as_ref()].into_iter().flatten() {
            let v = match crate::params::target_from_hex(x) {
                Ok(v) => v,
                Err(e) => return fail(e),
            };
            if v.is_zero() || v > z0_mining::U320::pow2(255) {
                return fail(format!("initial target {x} must be 1 to 2^255"));
            }
        }
    }
    if params.aux_chain_id != profile.aux_chain_id() {
        return fail(format!("aux_chain_id must be {:#06x}", profile.aux_chain_id()));
    }
    if params.genesis_time == 0 {
        return fail("genesis_time is not set".into());
    }
    let e = emission(params);
    if params.work().family_spacing() != e.family_block_target_seconds() {
        return fail("per-family spacing must be 90 s".into());
    }
    // Windows and finality.
    if (params.anchor_window, params.payment_window, params.finality_depth) != (rules::ANCHOR_WINDOW, rules::PAYMENT_WINDOW, Some(rules::FINALITY_DEPTH)) {
        return fail(format!(
            "anchor_window {}, payment_window {} and finality_depth {} are fixed by the profile",
            rules::ANCHOR_WINDOW,
            rules::PAYMENT_WINDOW,
            rules::FINALITY_DEPTH
        ));
    }
    let want = finality(profile, e);
    if params.finality != Some(want) {
        return fail(format!("finality must be the profile's: {}", serde_json::to_string(&want).unwrap_or_default()));
    }
    // Proof suites: only the dedicated circuits, from genesis.
    if params.payments.is_some() || params.staking_proofs.is_some() {
        return fail("the OpenVM verifiers (`payments`, `staking_proofs`) are refused".into());
    }
    if params.dev_stake_native && !dev_option(params, "native-stake") {
        return fail("native staking (NOT private) needs the `native-stake` dev option".into());
    }
    if params.dev_long_claim_window || params.dev_duty_weighted_claims {
        return fail("`dev_long_claim_window` and `dev_duty_weighted_claims` are for dev networks without a profile".into());
    }
    let no_suites = dev_option(params, "no-proof-suites");
    // Main and test: only the zero-knowledge suites. Dev with `upstream-suites`: only the upstream
    // ones (the kind's parameter set is checked with the pins, `PaymentSuitePins::check`).
    let upstream = dev && dev_option(params, "upstream-suites");
    let (ps, pk) = rules::PAYMENT_SUITE;
    let payment_kind_ok = |k: &str| if upstream { rules::UPSTREAM_PAYMENT_KINDS.contains(&k) } else { k == pk };
    let payment_ok = match params.payment_suites.as_slice() {
        [] => no_suites,
        [s] => {
            s.suite == ps
                && payment_kind_ok(&s.kind)
                && crate::params::payment_kind_params_id(&s.kind) == Some(s.params_id.as_str())
                && s.activation_height == 0
                && s.sunset_height.is_none()
                && s.protocol_version.unwrap_or(1) == 1
                && !no_suites
        }
        _ => false,
    };
    if !payment_ok {
        let kinds = if upstream { rules::UPSTREAM_PAYMENT_KINDS.join(" or ") } else { pk.to_string() };
        return fail(format!("payment_suites must be exactly suite {ps} kind {kinds} from height 0 (keys and manifest are operator-local)"));
    }
    // Forks: compiled into z0d on main and test; a dev network lists its own, of the same build.
    if !dev && !params.payment_forks.is_empty() {
        return fail("payment_forks: main and test use the fork table compiled into z0d; remove `payment_forks`".into());
    }
    if let Some(f) = params.payment_forks.iter().find(|f| crate::params::PaymentKind::parse(&f.suite.kind).is_none_or(|k| k.zero_knowledge() == upstream)) {
        return fail(format!("payment_forks: kind `{}` is not a suite of this network's build", f.suite.kind));
    }
    if let Err(e) = params.effective_payment_suites() {
        return fail(e);
    }
    if !dev {
        if let Err(e) = check_fork_table(profile, rules::PAYMENT_FORKS, rules::FORK_FLOOR) {
            return fail(e);
        }
        if params.aggregation.is_some() {
            return fail("aggregation: main and test use the rule compiled into z0d; remove `aggregation`".into());
        }
        if params.aux_lock.is_some() {
            return fail("aux_lock: main and test use the rule compiled into z0d; remove `aux_lock`".into());
        }
        if params.state_commitments.is_some() {
            return fail("state_commitments: main and test use the rule compiled into z0d; remove `state_commitments`".into());
        }
        if rules::AUX_LOCK_HEIGHT.is_some_and(|h| h <= rules::FORK_FLOOR) {
            return fail(format!("aux lock: the height must be above {}", rules::FORK_FLOOR));
        }
        if params.parent_split.is_some() {
            return fail("parent_split: main and test use the rule compiled into z0d; remove `parent_split`".into());
        }
        if rules::PARENT_SPLIT_HEIGHT.is_some_and(|h| h <= rules::FORK_FLOOR) {
            return fail(format!("parent split: the height must be above {}", rules::FORK_FLOOR));
        }
    }
    if params.aux_lock.is_some_and(|l| l.height == 0) {
        return fail("aux_lock: the height must be above 0".into());
    }
    if params.state_commitments == Some(0) {
        return fail("state_commitments: the height must be above 0".into());
    }
    if params.parent_split == Some(0) {
        return fail("parent_split: the height must be above 0".into());
    }
    match params.aggregation_pins() {
        Ok(Some(a)) => {
            if let Err(e) = a.check() {
                return fail(e);
            }
            if !dev && a.activation_height <= rules::FORK_FLOOR {
                return fail(format!("aggregation: activation_height must be above {}", rules::FORK_FLOOR));
            }
        }
        Ok(None) => {}
        Err(e) => return fail(e),
    }
    let (ss, sk) = rules::STAKE_SUITE;
    let sk = if upstream { rules::UPSTREAM_STAKE_KIND } else { sk };
    let stake_ok = match params.stake_suites.as_slice() {
        [] => no_suites,
        [s] => {
            s.suite == ss
                && s.kind == sk
                && crate::stake_suites::stake_kind_params_id(&s.kind) == Some(s.params_id.as_str())
                && s.activation_height == 0
                && s.sunset_height.is_none()
                && s.protocol_version.unwrap_or(1) == 1
                && !no_suites
        }
        _ => false,
    };
    if !stake_ok {
        return fail(format!("stake_suites must be exactly suite {ss} kind {sk} from height 0 (keys and manifest are operator-local)"));
    }
    // Anchoring: required from genesis, the approved set with the owner's treasuries.
    let Some(a) = &params.anchoring else {
        return fail("anchoring is required from genesis".into());
    };
    if a.required_from != 0 {
        return fail("anchoring.required_from must be 0".into());
    }
    if a.dev_qpow_unanchored && !dev_option(params, "no-quantus-anchor") {
        return fail("anchoring.dev_qpow_unanchored needs the `no-quantus-anchor` dev option".into());
    }
    // Main and test: `params(false)` refuses unset checkpoints and the dev flag.
    let registry = a.params(dev)?;
    if !dev_option(params, "regtest-parents") {
        let approved = crate::anchoring::AnchoringPins { required_from: 0, dev_qpow_unanchored: true, chains: approved_registry(0) }.params(true)?;
        let ids: Vec<u8> = a.chains.iter().map(|c| c.id).collect();
        let want = [ID_DGB, ID_DOGE, ID_QTC, ID_LTC];
        if ids.len() != want.len() || !want.iter().all(|i| ids.contains(i)) {
            return fail("anchoring must list exactly DigiByte (1), Dogecoin (2), Quantus (3) and Litecoin (4)".into());
        }
        for id in want {
            let (have, want) = (registry.chain(id).expect("listed"), approved.chain(id).expect("approved"));
            if have.treasury.script != want.treasury.script || have.families != want.families || have.activation != 0 {
                return fail(format!("anchor chain {id}: treasury, families and activation must match the main network registry"));
            }
            // Main and test: the parent chain's own consensus rules as well.
            if !dev
                && (have.format != want.format
                    || have.difficulty != want.difficulty
                    || have.positions != want.positions
                    || have.bip34 != want.bip34
                    || have.treasury.subsidy != want.treasury.subsidy)
            {
                return fail(format!("anchor chain {id}: header format, difficulty rule, positions, bip34 and subsidy must be the approved ones"));
            }
        }
    }
    Ok(notices)
}

/// Main and test: the suite key packages must be the ones this build pins for the profile
/// ([`suite_packages`], by the SHA3-512 of their `manifest.txt`). A dev network with mainnet
/// rules pins its own keys. Run by `z0d genesis` and at every start, after [`check`] (apart
/// from it, so the profile rules can be tested with stand-in key directories).
pub fn check_packages(params: &NetworkParams) -> Result<(), String> {
    let profile = Profile::of(params)?;
    let Some((pay, stake)) = main_suites(profile) else {
        return Ok(());
    };
    let pinned = |have: Option<&str>, want: &str| have.is_some_and(|h| h.eq_ignore_ascii_case(want));
    let who = format!("{} (profile {})", profile.file(), profile.name());
    if !pinned(params.payment_suites.first().map(|s| s.manifest_sha3_512.as_str()), &pay.manifest_sha3_512) {
        return Err(format!("{who}: payment suite 2 must be the {} package (manifest {})", pay.name, pay.manifest_sha3_512));
    }
    if !pinned(params.stake_suites.first().map(|s| s.manifest_sha3_512.as_str()), &stake.manifest_sha3_512) {
        return Err(format!("{who}: stake suite 2 must be the {} package (manifest {})", stake.name, stake.manifest_sha3_512));
    }
    Ok(())
}

/// What `z0d genesis` needs.
#[derive(Clone, Debug, Default)]
pub struct GenesisOptions {
    /// Dev only: the network name (default `z0-dev`; must start with it). Main and test have
    /// fixed names.
    pub name: Option<String>,
    pub genesis_time: u64,
    /// Premine recipient (launch reserve): a z0 address or hex capability for this chain.
    /// Because a capability is bound to its chain id, it must be made for this network name
    /// (`z0-wallet --network z0-main address --hex`).
    pub premine: String,
    /// Founder recipients. Required on main and test. Dev default: deterministic dev
    /// capabilities (NOT private).
    pub founders: [Option<String>; 2],
    /// Development fund. Required on main and test. Dev default: the deterministic dev
    /// capability (NOT private).
    pub development: Option<String>,
    /// Initial target 2^bits of every family (default 236).
    pub target_bits: Option<u32>,
    /// Measured hashrate per family (hashes per second: sha256d, qpow, scrypt), replacing
    /// `target_bits` for that family: its first target finds one block per 90 s (all three
    /// families mining) at that rate.
    pub initial_hashrate: [Option<f64>; 3],
    /// PA2 key directory (its `manifest.txt` is pinned by SHA3-512).
    pub pa2_keys: Option<String>,
    /// SA2 key directory (`sa2-main` on main and dev with mainnet rules, `sa2-test` on test).
    pub sa2_keys: Option<String>,
    /// Anchoring pins. Main and test: the approved registry with each chain's checkpoint.
    pub anchoring: Option<crate::anchoring::AnchoringPins>,
    /// Dev only.
    pub dev_options: Vec<String>,
    /// Governance public keys (hex, or a file holding the hex), 1 to 5. Required on main and
    /// test. Dev default: the deterministic dev keys (NOT secret).
    pub governance_keys: Vec<String>,
    /// Signatures an update needs (default 2, or 1 with a single key).
    pub governance_threshold: Option<u8>,
    /// The network-wide SHA256d and Scrypt parent treasury (`aux_treasury_script`): a hex output
    /// script, or `kind:address` with kind ltc, doge, dgb or xec. Required on main and test.
    /// Dev default: the dev placeholder.
    pub aux_treasury: Option<String>,
}

/// The `aux_treasury_script` hex of a `--aux-treasury` value (hex script or `kind:address`).
pub fn aux_treasury_hex(text: &str) -> Result<String, String> {
    let t = text.trim();
    let script = match t.split_once(':') {
        Some((kind @ ("ltc" | "doge" | "dgb" | "xec"), address)) => crate::anchoring::treasury_script(address.trim(), kind)?,
        Some((kind, _)) => return Err(format!("--aux-treasury: unknown address kind `{kind}` (ltc, doge, dgb, xec) or a hex output script")),
        None => hex::decode(t).map_err(|_| format!("--aux-treasury `{t}`: neither a hex output script nor kind:address"))?,
    };
    let hex = hex::encode(script);
    crate::params::aux_treasury_script(&hex).map_err(|e| format!("--aux-treasury: {e}"))?;
    Ok(hex)
}

/// The genesis governance pins: the given keys (main, test, dev), or the dev key set.
fn governance(dev: bool, o: &GenesisOptions) -> Result<crate::params::GovernancePins, String> {
    if o.governance_keys.is_empty() {
        return Ok(crate::params::GovernancePins::dev());
    }
    let keys = o
        .governance_keys
        .iter()
        .map(|k| {
            let k = k.trim();
            if hex::decode(k).is_ok() {
                Ok(k.to_ascii_lowercase())
            } else {
                std::fs::read_to_string(k).map(|t| t.trim().to_ascii_lowercase()).map_err(|e| format!("--governance-key {k}: {e}"))
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    let threshold = o.governance_threshold.unwrap_or(if keys.len() > 1 { 2 } else { 1 });
    let delay = if dev { z0_ledger::governance::DEV_DELAY } else { z0_ledger::governance::MAINNET_DELAY };
    let g = crate::params::GovernancePins { keys, threshold, delay };
    g.params()?;
    if !dev && g.uses_dev_keys() {
        return Err("--governance-key: a deterministic dev key cannot govern main or test".into());
    }
    Ok(g)
}

/// `cap` decodes as a capability for `chain_id` and makes notes of `note_version` (a version 2
/// capability for 2, a version 3 one for 3).
fn capability_of_version(cap: &[u8], chain_id: [u8; 32], note_version: u16) -> Result<(), String> {
    let c = z0_relation::RecipientCapability::from_bytes(cap, chain_id).map_err(|e| format!("not a capability for this chain: {e:?}"))?;
    let want = if note_version == z0_relation::TAGGED_NOTE_VERSION { z0_relation::TAGGED_CAPABILITY_VERSION } else { z0_relation::RECIPIENT_CAPABILITY_VERSION };
    if c.version() != want {
        let flags = match note_version {
            z0_relation::TAGGED_NOTE_VERSION => format!(
                "--note-version {note_version} --binding-prover <pa2-prover> --binding-kind <the payment suite kind of getpaymentsuites, {} on main and test>",
                rules::PAYMENT_SUITE.1
            ),
            _ => format!("--note-version {note_version}"),
        };
        return Err(format!(
            "a version {} capability; this network has note version {note_version} and pays version {want} capabilities only (create the wallet with {flags})",
            c.version()
        ));
    }
    Ok(())
}

fn recipient(text: &str, chain_id: [u8; 32], what: &str) -> Result<String, String> {
    let t = text.trim();
    let b = if crate::node::is_address_text(t) {
        z0_address::decode(t, chain_id).map_err(|e| format!("{what}: {e}"))?
    } else {
        hex::decode(t).map_err(|_| format!("{what}: neither a z0 address nor a hex capability"))?
    };
    capability_of_version(&b, chain_id, rules::NOTE_VERSION).map_err(|e| format!("{what}: {e}"))?;
    Ok(hex::encode(b))
}

/// The payment suite kind `z0d genesis` writes: main's, or with the dev option
/// `upstream-suites` the upstream `pa2-v1`.
fn genesis_payment_kind(o: &GenesisOptions) -> (&'static str, &'static str) {
    if o.dev_options.iter().any(|s| s == "upstream-suites") {
        (rules::UPSTREAM_PAYMENT_KINDS[0], crate::params::UPSTREAM_PARAMS_ID)
    } else {
        (rules::PAYMENT_SUITE.1, rules::PARAMS_ID)
    }
}

/// The package directory name of a default key path (`pa2-test` of `payment-suites/pa2-test`).
fn key_dir(keys: &str) -> &str {
    keys.rsplit('/').next().unwrap_or(keys)
}

fn manifest_pin(dir: &str) -> Result<String, String> {
    use sha3::{Digest, Sha3_512};
    let m = std::fs::read(std::path::Path::new(dir).join("manifest.txt")).map_err(|e| format!("{dir}/manifest.txt: {e}"))?;
    Ok(hex::encode(Sha3_512::digest(&m)))
}

/// The parameters of a new chain of `profile`, checked by [`check`]: `genesis.json` of main or
/// test, or the `network.json` of a dev network with mainnet rules.
pub fn genesis_params(profile: Profile, o: &GenesisOptions) -> Result<NetworkParams, String> {
    let dev = profile == Profile::Dev;
    if o.genesis_time == 0 {
        return Err("--genesis-time is required".into());
    }
    if o.premine.trim().is_empty() {
        return Err("--premine <z0 address or hex capability for this network> is required".into());
    }
    if !dev {
        if o.name.as_deref().is_some_and(|n| n != profile.default_network()) {
            return Err(format!("the network name of {} is {}; --name is for dev networks", profile.name(), profile.default_network()));
        }
        if !o.dev_options.is_empty() {
            return Err(format!("--dev-option exists only on dev networks, not on {}", profile.name()));
        }
        let missing: Vec<&str> = [
            ("--founder1", o.founders[0].is_none()),
            ("--founder2", o.founders[1].is_none()),
            ("--development", o.development.is_none()),
            ("--pa2-keys", o.pa2_keys.is_none()),
            ("--sa2-keys", o.sa2_keys.is_none()),
            ("--anchoring", o.anchoring.is_none()),
            ("--governance-key", o.governance_keys.is_empty()),
            ("--aux-treasury", o.aux_treasury.is_none()),
        ]
        .iter()
        .filter_map(|(k, m)| m.then_some(*k))
        .collect();
        if !missing.is_empty() {
            return Err(format!("{} needs every genesis value; missing: {}", profile.default_network(), missing.join(", ")));
        }
    }
    let mut p = NetworkParams::dev(o.genesis_time);
    p.network = match (&o.name, dev) {
        (Some(n), true) => n.clone(),
        _ => profile.default_network().into(),
    };
    let bits = o.target_bits.unwrap_or(rules::DEFAULT_TARGET_BITS);
    (p.sha256d_target_bits, p.qpow_target_bits, p.scrypt_target_bits) = (bits, bits, Some(bits));
    if !dev {
        (p.asert_half_life, p.future_limit) = (Some(rules::ASERT_HALF_LIFE), Some(rules::FUTURE_LIMIT));
        p.family_min_spacing = Some(rules::FAMILY_MIN_SPACING);
        p.quantus_rewards_preimage = Some(crate::anchoring::QTC_TREASURY_INNER_HASH.into());
    }
    p.aux_treasury_script = o.aux_treasury.as_deref().map(aux_treasury_hex).transpose()?;
    if !dev || o.initial_hashrate.iter().any(Option::is_some) {
        let spacing = rules::FAMILY_SPACING_SECONDS;
        let t = |i: usize| -> Result<String, String> {
            match o.initial_hashrate[i].or((!dev).then_some(rules::LAUNCH_HASHRATE[i])) {
                Some(h) => Ok(crate::params::target_for_hashrate(h, spacing)?.to_be_hex()[16..].to_string()),
                None => Ok(z0_mining::U320::pow2(bits).to_be_hex()[16..].to_string()),
            }
        };
        p.initial_targets = Some(crate::params::InitialTargets { sha256d: t(0)?, qpow: t(1)?, scrypt: Some(t(2)?) });
    }
    p.aux_chain_id = profile.aux_chain_id();
    (p.anchor_window, p.payment_window, p.finality_depth) = (rules::ANCHOR_WINDOW, rules::PAYMENT_WINDOW, Some(rules::FINALITY_DEPTH));
    (p.note_version, p.registry) = (Some(rules::NOTE_VERSION), Some(rules::REGISTRY));
    p.fee_floor = Some(rules::FEE_FLOOR_PINS);
    let chain_id = p.chain().chain_id;
    let dev_cap = |label: &str| hex::encode(crate::params::dev_capability_for(chain_id, label, rules::NOTE_VERSION));
    p.development_capability = match &o.development {
        Some(d) => recipient(d, chain_id, "development")?,
        None => dev_cap(DEV_CAPABILITY_LABELS[0]),
    };
    let founder = |i: usize| -> Result<String, String> {
        match &o.founders[i] {
            Some(t) => recipient(t, chain_id, &format!("founder {}", i + 1)),
            None => Ok(dev_cap(DEV_CAPABILITY_LABELS[i + 1])),
        }
    };
    p.profile = Some(ProfilePins {
        name: profile.name().into(),
        launch_reserve: recipient(&o.premine, chain_id, "premine")?,
        founders: [founder(0)?, founder(1)?],
        dev_options: o.dev_options.clone(),
    });
    p.reward_accounts = Some(rules::reward_account_pins(p.emission()));
    p.finality = Some(finality(profile, p.emission()));
    let (pa2, sa2) = suite_packages(profile).unwrap_or((rules::PA2_MAIN, rules::SA2_MAIN));
    p.governance = Some(governance(dev, o)?);
    if let Some(dir) = &o.pa2_keys {
        // The payment keys' manifest must be for this profile's reward maturity and note version
        // (`pa2-main`: a first line `maturity 20160`, then `note 3`; `pa2-test`: `maturity 2880`;
        // no maturity line = the dev's 10,080, no note line = version 2), as z0d checks at start.
        let want = p.emission().reward_maturity_blocks;
        let text = std::fs::read_to_string(std::path::Path::new(dir).join("manifest.txt")).map_err(|e| format!("{dir}/manifest.txt: {e}"))?;
        let mut lines = text.lines().peekable();
        let got = match lines.peek().and_then(|l| l.strip_prefix("maturity ")) {
            None => z0_stake::StakeParams::DEV.reward_maturity_blocks,
            Some(m) => {
                let m = m.trim().parse::<u64>().map_err(|_| format!("{dir}/manifest.txt: bad `maturity` line"))?;
                lines.next();
                m
            }
        };
        if got != want {
            return Err(format!("--pa2-keys {dir}: the manifest is for reward maturity {got}, this network needs {want} (use the {} key package)", key_dir(pa2.keys)));
        }
        let note = match lines.peek().and_then(|l| l.strip_prefix("note ")) {
            None => z0_relation::RECIPIENT_NOTE_VERSION,
            Some(n) => n.trim().parse::<u16>().map_err(|_| format!("{dir}/manifest.txt: bad `note` line"))?,
        };
        if note != p.note_version() {
            return Err(format!(
                "--pa2-keys {dir}: the manifest is for note version {note}, this network has note version {} (use the {} key package of note version {})",
                p.note_version(),
                key_dir(pa2.keys),
                p.note_version()
            ));
        }
        let (kind, params_id) = genesis_payment_kind(o);
        p.payment_suites = vec![crate::params::PaymentSuitePins {
            suite: rules::PAYMENT_SUITE.0,
            name: if got == z0_stake::StakeParams::DEV.reward_maturity_blocks { "PA2-DEV".into() } else { pa2.name.into() },
            kind: kind.into(),
            protocol_version: None,
            activation_height: 0,
            sunset_height: None,
            keys: dir.clone(),
            manifest_sha3_512: manifest_pin(dir)?,
            params_id: params_id.into(),
        }];
    }
    if let Some(dir) = &o.sa2_keys {
        // The stake keys' manifest must name this profile's relation parameters (`sa2-main`:
        // a first line `params 2880 20160`, `sa2-test`: `params 2880 2880`, with ` 3` after it for
        // note version 3; no line = the dev values 1440 / 10,080 with note version 2).
        let want = z0_stake::StakeParams::from_emission(p.emission()).with_note_version(p.note_version());
        let text = std::fs::read_to_string(std::path::Path::new(dir).join("manifest.txt")).map_err(|e| format!("{dir}/manifest.txt: {e}"))?;
        let line = text.lines().next().and_then(|l| l.strip_prefix("params ")).map(str::to_string);
        let got = match line {
            None => z0_stake::StakeParams::DEV,
            Some(l) => {
                let v: Vec<u64> = l.split_whitespace().filter_map(|x| x.parse().ok()).collect();
                match v.as_slice() {
                    [e, m] => z0_stake::StakeParams { epoch_blocks: *e, reward_maturity_blocks: *m, note_version: z0_relation::RECIPIENT_NOTE_VERSION },
                    [e, m, 3] => z0_stake::StakeParams { epoch_blocks: *e, reward_maturity_blocks: *m, note_version: z0_relation::TAGGED_NOTE_VERSION },
                    _ => return Err(format!("{dir}/manifest.txt: bad `params` line")),
                }
            }
        };
        if got != want {
            return Err(format!(
                "--sa2-keys {dir}: the manifest is for epoch {} / maturity {} / note version {}, this network needs {} / {} / {} (use the {} key package)",
                got.epoch_blocks,
                got.reward_maturity_blocks,
                got.note_version,
                want.epoch_blocks,
                want.reward_maturity_blocks,
                want.note_version,
                key_dir(sa2.keys)
            ));
        }
        let upstream = o.dev_options.iter().any(|s| s == "upstream-suites");
        let (kind, params_id) =
            if upstream { (rules::UPSTREAM_STAKE_KIND, crate::params::UPSTREAM_PARAMS_ID) } else { (rules::STAKE_SUITE.1, rules::PARAMS_ID) };
        p.stake_suites = vec![crate::stake_suites::StakeSuitePins {
            suite: rules::STAKE_SUITE.0,
            name: if got == z0_stake::StakeParams::DEV { "SA2-DEV".into() } else { sa2.name.into() },
            kind: kind.into(),
            protocol_version: None,
            activation_height: 0,
            sunset_height: None,
            keys: dir.clone(),
            manifest_sha3_512: manifest_pin(dir)?,
            params_id: params_id.into(),
        }];
    }
    p.anchoring = o.anchoring.clone();
    check(&p)?;
    Ok(p)
}
